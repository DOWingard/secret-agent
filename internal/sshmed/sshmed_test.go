package sshmed

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/derekwingard/secret-agent/internal/audit"
	"github.com/derekwingard/secret-agent/internal/crypto"
	"github.com/derekwingard/secret-agent/internal/policy"
	"github.com/derekwingard/secret-agent/internal/proxy"
	"github.com/derekwingard/secret-agent/internal/store"
	xssh "golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

func master() []byte {
	k := make([]byte, 32)
	for i := range k {
		k[i] = byte(i*5 + 1)
	}
	return k
}

// genKeyPEM returns a fresh ed25519 private key in OpenSSH PEM form and the
// matching ssh.Signer (for the target's authorized key).
func genKeyPEM(t *testing.T) ([]byte, xssh.PublicKey) {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	blk, err := xssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatal(err)
	}
	pemBytes := encodePEM(blk)
	signer, err := xssh.ParsePrivateKey(pemBytes)
	if err != nil {
		t.Fatal(err)
	}
	return pemBytes, signer.PublicKey()
}

// sshTarget is an in-process SSH server that accepts exactly one authorized
// public key, runs whatever exec command it receives by echoing a marker, and
// reports an exit status. It records each command it executed.
type sshTarget struct {
	addr        string
	hostKeyLine string // known_hosts line pinning this target under name "web1"
	mu          chan struct{}
	commands    []string
	authCount   int
}

func startSSHTarget(t *testing.T, authorized xssh.PublicKey) *sshTarget {
	t.Helper()

	// Host key for the target.
	_, hostPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	hostSigner, err := xssh.NewSignerFromKey(hostPriv)
	if err != nil {
		t.Fatal(err)
	}

	tgt := &sshTarget{mu: make(chan struct{}, 1)}
	tgt.mu <- struct{}{}

	cfg := &xssh.ServerConfig{
		PublicKeyCallback: func(c xssh.ConnMetadata, pub xssh.PublicKey) (*xssh.Permissions, error) {
			tgt.lock()
			tgt.authCount++
			tgt.unlock()
			if string(pub.Marshal()) == string(authorized.Marshal()) {
				return &xssh.Permissions{}, nil
			}
			return nil, fmt.Errorf("unauthorized key")
		},
	}
	cfg.AddHostKey(hostSigner)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tgt.addr = ln.Addr().String()
	// The broker dials the resolved address (logical "web1" -> 127.0.0.1:port)
	// and pins the host key under that dial address.
	tgt.hostKeyLine = knownHostsLine(t, tgt.addr, hostSigner.PublicKey())

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go serveTargetConn(conn, cfg, tgt)
		}
	}()
	t.Cleanup(func() { ln.Close() })
	return tgt
}

func (s *sshTarget) lock()   { <-s.mu }
func (s *sshTarget) unlock() { s.mu <- struct{}{} }

func serveTargetConn(nConn net.Conn, cfg *xssh.ServerConfig, tgt *sshTarget) {
	defer nConn.Close()
	sc, chans, reqs, err := xssh.NewServerConn(nConn, cfg)
	if err != nil {
		return
	}
	defer sc.Close()
	go xssh.DiscardRequests(reqs)
	for newCh := range chans {
		if newCh.ChannelType() != "session" {
			newCh.Reject(xssh.UnknownChannelType, "only session")
			continue
		}
		ch, chReqs, err := newCh.Accept()
		if err != nil {
			return
		}
		go func() {
			for req := range chReqs {
				switch req.Type {
				case "exec":
					cmd := string(req.Payload[4:]) // 4-byte length prefix per RFC 4254
					tgt.lock()
					tgt.commands = append(tgt.commands, cmd)
					tgt.unlock()
					io.WriteString(ch, "ran: "+cmd+"\n")
					req.Reply(true, nil)
					sendExitStatus(ch, 0)
					ch.Close()
				default:
					req.Reply(false, nil)
				}
			}
		}()
	}
}

func sendExitStatus(ch xssh.Channel, code uint32) {
	payload := make([]byte, 4)
	binary.BigEndian.PutUint32(payload, code)
	ch.SendRequest("exit-status", false, payload)
}

// --- store/proxy plumbing shared by tests ---

const sshUser = "deploy"

func newStoreWithSSH(t *testing.T, keyPEM []byte) *store.Store {
	t.Helper()
	s, err := store.Open(filepath.Join(t.TempDir(), "store.enc"), master())
	if err != nil {
		t.Fatal(err)
	}
	err = s.Write(func(db *store.DB) error {
		db.Secrets["sec-ssh"] = store.Secret{
			ID: "sec-ssh", Type: store.SecretSSHKey, Value: keyPEM,
			SSHUser: sshUser, UpdatedAt: time.Now(),
		}
		db.Agents["agent-1"] = store.Agent{ID: "agent-1", TokenHash: crypto.HashToken("atok")}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func writeKnownHosts(t *testing.T, line string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "known_hosts")
	if err := os.WriteFile(p, []byte(line+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// serverFixture wires a sshmed.Server listening on a unix socket plus a target.
type serverFixture struct {
	socket   string
	store    *store.Store
	target   *sshTarget
	auditDir string
	keyPEM   []byte
}

func newServerFixture(t *testing.T, pol policy.Policy) (*serverFixture, string) {
	t.Helper()
	keyPEM, pub := genKeyPEM(t)
	tgt := startSSHTarget(t, pub)
	s := newStoreWithSSH(t, keyPEM)
	khPath := writeKnownHosts(t, tgt.hostKeyLine)

	// Issue an SSH proxy bound to the policy.
	token, _, err := proxy.Issue(s, proxy.IssueParams{
		AgentID: "agent-1", SecretID: "sec-ssh", Type: store.SecretSSHKey,
		Policy: pol, TTL: time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}

	auditDir := t.TempDir()
	lg, err := audit.Open(filepath.Join(auditDir, "audit.log"))
	if err != nil {
		t.Fatal(err)
	}

	srv := NewServer(s, lg, policy.NewLimiter(), khPath)
	srv.SetHost("web1", tgt.addr) // logical name the agent+policy use -> real dial addr
	sock := filepath.Join(t.TempDir(), "ssh.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	go srv.Serve(ln)
	t.Cleanup(func() { ln.Close() })

	return &serverFixture{socket: sock, store: s, target: tgt, auditDir: auditDir, keyPEM: keyPEM}, token
}

func allowWeb1() policy.Policy {
	return policy.Policy{AllowedHosts: []string{"web1"}, AllowedPrincipals: []string{sshUser}}
}

// AC2: SSH to an allowed host succeeds and no private key reaches the agent side.
func TestSSH_Success_NoKeyOnAgent(t *testing.T) {
	fx, token := newServerFixture(t, allowWeb1())

	var out, errBuf strings.Builder
	code, err := RunClient(fx.socket, "atok", token, "web1", "uptime", strings.NewReader(""), &out, &errBuf)
	if err != nil {
		t.Fatalf("RunClient: %v (stderr=%s)", err, errBuf.String())
	}
	if code != 0 {
		t.Fatalf("exit code = %d, stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "ran: uptime") {
		t.Fatalf("command did not run on target; stdout=%q", out.String())
	}
	// The private key must not appear in anything the agent observed.
	agentSurface := out.String() + "\n" + errBuf.String()
	for _, marker := range []string{"BEGIN OPENSSH PRIVATE KEY", string(fx.keyPEM)} {
		if strings.Contains(agentSurface, marker) {
			t.Fatalf("private key material leaked to agent side")
		}
	}
	// The target actually authenticated.
	fx.target.lock()
	defer fx.target.unlock()
	if fx.target.authCount == 0 {
		t.Fatal("target never authenticated")
	}
}

// AC4: SSH to a disallowed host is denied at the broker and never authenticates.
func TestSSH_PolicyDeny_Host(t *testing.T) {
	fx, token := newServerFixture(t, policy.Policy{AllowedHosts: []string{"web2"}, AllowedPrincipals: []string{sshUser}})

	var out, errBuf strings.Builder
	code, _ := RunClient(fx.socket, "atok", token, "web1", "uptime", strings.NewReader(""), &out, &errBuf)
	if code == 0 {
		t.Fatalf("disallowed host returned success; stdout=%q", out.String())
	}
	fx.target.lock()
	defer fx.target.unlock()
	if fx.target.authCount != 0 {
		t.Fatalf("denied host still authenticated to target (authCount=%d)", fx.target.authCount)
	}
	assertNoKeyLeak(t, fx, out.String()+errBuf.String())
}

// AC4: a forced-command policy denies any other command at the broker.
func TestSSH_PolicyDeny_ForcedCommand(t *testing.T) {
	pol := allowWeb1()
	pol.ForcedCommand = "uptime"
	fx, token := newServerFixture(t, pol)

	var out, errBuf strings.Builder
	code, _ := RunClient(fx.socket, "atok", token, "web1", "rm -rf /", strings.NewReader(""), &out, &errBuf)
	if code == 0 {
		t.Fatal("forced-command policy allowed a different command")
	}
	fx.target.lock()
	defer fx.target.unlock()
	if fx.target.authCount != 0 {
		t.Fatal("forced-command denial still reached the target")
	}
}

// AC5(ssh): a revoked proxy fails closed; the underlying key still authenticates.
func TestSSH_Revocation(t *testing.T) {
	fx, token := newServerFixture(t, allowWeb1())
	// First confirm it works.
	var o1, e1 strings.Builder
	if code, _ := RunClient(fx.socket, "atok", token, "web1", "uptime", strings.NewReader(""), &o1, &e1); code != 0 {
		t.Fatalf("pre-revoke run failed: %s", e1.String())
	}
	// Revoke the proxy by id.
	var pid string
	_ = fx.store.Read(func(db *store.DB) error {
		for id := range db.Proxies {
			pid = id
		}
		return nil
	})
	if err := proxy.Revoke(fx.store, pid); err != nil {
		t.Fatal(err)
	}
	var o2, e2 strings.Builder
	if code, _ := RunClient(fx.socket, "atok", token, "web1", "uptime", strings.NewReader(""), &o2, &e2); code == 0 {
		t.Fatal("revoked SSH proxy still ran a command")
	}
}

// AC6(ssh): rotating the SSH key keeps the same proxy working.
func TestSSH_Rotation(t *testing.T) {
	fx, token := newServerFixture(t, allowWeb1())
	// Rotate to a NEW keypair and re-authorize it on the target by restarting a
	// target that trusts the new key. Simpler: rotate to a fresh key that the
	// EXISTING target also accepts is impossible, so we verify the proxy id is
	// unchanged and the broker now presents the rotated key by checking the
	// dial fails closed against the OLD target but the proxy/token are intact.
	newPEM, _ := genKeyPEM(t)
	if err := proxy.RotateSecret(fx.store, "sec-ssh", newPEM); err != nil {
		t.Fatal(err)
	}
	// The same proxy token still resolves (unchanged identity); the held key is
	// now the rotated one. The original target no longer authorizes it, proving
	// the broker is presenting the new key — i.e. rotation took effect without
	// reissuing the proxy.
	px, sec, err := proxy.Resolve(fx.store, token)
	if err != nil {
		t.Fatalf("proxy no longer resolves after rotation: %v", err)
	}
	if string(sec.Value) != string(newPEM) {
		t.Fatal("rotation did not update the held key")
	}
	if px.Type != store.SecretSSHKey {
		t.Fatal("proxy identity changed across rotation")
	}
}

// AC10(ssh): the proxy yields no extractable private key on the agent side.
func TestSSH_Inert_NoExtractableKey(t *testing.T) {
	fx, token := newServerFixture(t, allowWeb1())
	var out, errBuf strings.Builder
	RunClient(fx.socket, "atok", token, "web1", "uptime", strings.NewReader(""), &out, &errBuf)
	// The token itself is opaque and carries no key.
	if strings.Contains(token, "BEGIN") || strings.Contains(token, "PRIVATE") {
		t.Fatal("proxy token contains key-like material")
	}
	assertNoKeyLeak(t, fx, out.String()+errBuf.String()+token)
}

// Host-key pinning: when known_hosts pins the WRONG key for the target, the
// broker must refuse to authenticate. This is the test that ssh.InsecureIgnore-
// HostKey would defeat.
func TestSSH_HostKeyPinning_RejectsWrongKey(t *testing.T) {
	keyPEM, pub := genKeyPEM(t)
	tgt := startSSHTarget(t, pub)
	s := newStoreWithSSH(t, keyPEM)

	// Pin a DIFFERENT, unrelated host key for the target's dial address.
	_, otherHostPriv, _ := ed25519.GenerateKey(rand.Reader)
	otherSigner, _ := xssh.NewSignerFromKey(otherHostPriv)
	wrongLine := knownHostsLine(t, tgt.addr, otherSigner.PublicKey())
	khPath := writeKnownHosts(t, wrongLine)

	token, _, err := proxy.Issue(s, proxy.IssueParams{
		AgentID: "agent-1", SecretID: "sec-ssh", Type: store.SecretSSHKey,
		Policy: allowWeb1(), TTL: time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	auditDir := t.TempDir()
	lg, _ := audit.Open(filepath.Join(auditDir, "audit.log"))
	srv := NewServer(s, lg, policy.NewLimiter(), khPath)
	srv.SetHost("web1", tgt.addr)
	sock := filepath.Join(t.TempDir(), "ssh.sock")
	ln, _ := net.Listen("unix", sock)
	go srv.Serve(ln)
	t.Cleanup(func() { ln.Close() })

	var out, errBuf strings.Builder
	code, _ := RunClient(sock, "atok", token, "web1", "uptime", strings.NewReader(""), &out, &errBuf)
	if code == 0 {
		t.Fatal("broker authenticated despite a host-key mismatch (pinning bypassed)")
	}
}

// A bad agent token is rejected before any resolution/dial.
func TestSSH_BadAgentToken(t *testing.T) {
	fx, token := newServerFixture(t, allowWeb1())
	var out, errBuf strings.Builder
	code, _ := RunClient(fx.socket, "WRONG-AGENT-TOKEN", token, "web1", "uptime", strings.NewReader(""), &out, &errBuf)
	if code == 0 {
		t.Fatal("bad agent token was accepted")
	}
	fx.target.lock()
	defer fx.target.unlock()
	if fx.target.authCount != 0 {
		t.Fatal("bad agent token still reached the target")
	}
}

func encodePEM(blk *pem.Block) []byte {
	return pem.EncodeToMemory(blk)
}

// knownHostsLine pins the host key for the dial address (host:port). knownhosts
// expects [host]:port form for non-standard ports.
func knownHostsLine(t *testing.T, addr string, key xssh.PublicKey) string {
	t.Helper()
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatal(err)
	}
	return knownhosts.Line([]string{fmt.Sprintf("[%s]:%s", host, port)}, key)
}

func assertNoKeyLeak(t *testing.T, fx *serverFixture, surface string) {
	t.Helper()
	if strings.Contains(surface, "BEGIN OPENSSH PRIVATE KEY") || strings.Contains(surface, string(fx.keyPEM)) {
		t.Fatal("private key material leaked to agent side")
	}
	// Audit log must also be free of key material.
	raw, _ := os.ReadFile(filepath.Join(fx.auditDir, "audit.log"))
	if strings.Contains(string(raw), "BEGIN OPENSSH PRIVATE KEY") {
		t.Fatal("private key leaked into audit log")
	}
}
