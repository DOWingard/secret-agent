// Package test contains the cross-package, end-to-end acceptance suite. This
// file is the shared harness: it boots a real broker over real listeners, runs
// an in-process mock upstream API, and runs an in-process SSH target whose host
// key is pinned for the broker. It is consumed by the acceptance and
// cross-process tests in this directory.
package test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/derekwingard/secret-agent/internal/broker"
	"github.com/derekwingard/secret-agent/internal/config"
	"github.com/derekwingard/secret-agent/internal/mockapi"
	xssh "golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

// AdminToken is the admin token every harness broker uses.
const AdminToken = "harness-admin-token"

// Broker is a running broker plus the addresses/paths a test needs to drive it.
type Broker struct {
	EgressURL   string
	EgressAddr  string
	AdminSocket string
	SSHSocket   string
	AuditPath   string
	StorePath   string
	MasterKey   []byte
	KnownHosts  string
	Inst        *broker.Broker
}

// BootBroker starts a broker against a temp directory over real listeners and
// waits until all three are reachable.
func BootBroker(t *testing.T) *Broker {
	t.Helper()
	dir := t.TempDir()
	master := make([]byte, 32)
	if _, err := rand.Read(master); err != nil {
		t.Fatal(err)
	}
	kh := filepath.Join(dir, "known_hosts")
	if err := os.WriteFile(kh, []byte(""), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{
		MasterKey:   master,
		AdminToken:  AdminToken,
		KnownHosts:  kh,
		StorePath:   filepath.Join(dir, "store.enc"),
		AuditPath:   filepath.Join(dir, "audit.log"),
		EgressAddr:  freeAddr(t),
		SSHSocket:   filepath.Join(dir, "ssh.sock"),
		AdminSocket: filepath.Join(dir, "admin.sock"),
	}
	inst, err := broker.New(cfg)
	if err != nil {
		t.Fatalf("broker.New: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	go func() { _ = inst.Run(ctx) }()
	t.Cleanup(cancel)

	b := &Broker{
		EgressURL: "http://" + cfg.EgressAddr, EgressAddr: cfg.EgressAddr,
		AdminSocket: cfg.AdminSocket, SSHSocket: cfg.SSHSocket,
		AuditPath: cfg.AuditPath, StorePath: cfg.StorePath,
		MasterKey: master, KnownHosts: cfg.KnownHosts, Inst: inst,
	}
	b.waitReady(t)
	return b
}

func (b *Broker) waitReady(t *testing.T) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if c, err := net.Dial("unix", b.AdminSocket); err == nil {
			c.Close()
			if tc, err := net.Dial("tcp", b.EgressAddr); err == nil {
				tc.Close()
				return
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("broker did not become ready")
}

// MasterKeyB64 is the base64 master key, for spawning a child broker with the
// same env.
func (b *Broker) MasterKeyB64() string { return base64.StdEncoding.EncodeToString(b.MasterKey) }

// Admin performs an admin API call over the unix socket and returns the status
// and decoded JSON body.
func (b *Broker) Admin(t *testing.T, method, path string, body any) (int, map[string]any) {
	t.Helper()
	hc := &http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", b.AdminSocket)
		},
	}}
	var rdr io.Reader
	if body != nil {
		raw, _ := json.Marshal(body)
		rdr = bytes.NewReader(raw)
	}
	req, _ := http.NewRequest(method, "http://admin"+path, rdr)
	req.Header.Set("Authorization", "Bearer "+AdminToken)
	resp, err := hc.Do(req)
	if err != nil {
		t.Fatalf("admin %s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	out := map[string]any{}
	if len(bytes.TrimSpace(raw)) > 0 {
		_ = json.Unmarshal(raw, &out)
	}
	return resp.StatusCode, out
}

// Mock is a running mock upstream API plus a hit counter.
type Mock struct {
	URL  string
	hits int32
	mu   sync.Mutex
}

// Hits returns the number of requests the mock has received.
func (m *Mock) Hits() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return int(m.hits)
}

// StartMock launches an in-process mock upstream that accepts realKey.
func StartMock(t *testing.T, realKey string) *Mock {
	t.Helper()
	m := &Mock{}
	h := mockapi.Handler(mockapi.Config{RealKey: realKey, HeaderName: "Authorization", HeaderTmpl: "Bearer %s"})
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		m.mu.Lock()
		m.hits++
		m.mu.Unlock()
		h.ServeHTTP(w, r)
	})}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })
	m.URL = "http://" + ln.Addr().String()
	return m
}

// SSHTarget is an in-process SSH server accepting one authorized key.
type SSHTarget struct {
	Addr        string
	HostKeyLine string
	mu          sync.Mutex
	authCount   int
	commands    []string
}

// AuthCount returns how many auth attempts the target saw.
func (s *SSHTarget) AuthCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.authCount
}

// Commands returns the exec commands the target ran.
func (s *SSHTarget) Commands() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.commands...)
}

// StartSSHTarget launches an SSH server that authorizes exactly authorized and
// pins its host key in a known_hosts line for the broker.
func StartSSHTarget(t *testing.T, authorized xssh.PublicKey) *SSHTarget {
	t.Helper()
	_, hostPriv, _ := ed25519.GenerateKey(rand.Reader)
	hostSigner, _ := xssh.NewSignerFromKey(hostPriv)
	tgt := &SSHTarget{}
	cfg := &xssh.ServerConfig{
		PublicKeyCallback: func(c xssh.ConnMetadata, pub xssh.PublicKey) (*xssh.Permissions, error) {
			tgt.mu.Lock()
			tgt.authCount++
			tgt.mu.Unlock()
			if string(pub.Marshal()) == string(authorized.Marshal()) {
				return &xssh.Permissions{}, nil
			}
			return nil, fmt.Errorf("unauthorized")
		},
	}
	cfg.AddHostKey(hostSigner)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tgt.Addr = ln.Addr().String()
	host, port, _ := net.SplitHostPort(tgt.Addr)
	tgt.HostKeyLine = knownhosts.Line([]string{fmt.Sprintf("[%s]:%s", host, port)}, hostSigner.PublicKey())
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go serveTarget(conn, cfg, tgt)
		}
	}()
	t.Cleanup(func() { ln.Close() })
	return tgt
}

func serveTarget(nConn net.Conn, cfg *xssh.ServerConfig, tgt *SSHTarget) {
	defer nConn.Close()
	sc, chans, reqs, err := xssh.NewServerConn(nConn, cfg)
	if err != nil {
		return
	}
	defer sc.Close()
	go xssh.DiscardRequests(reqs)
	for nc := range chans {
		if nc.ChannelType() != "session" {
			nc.Reject(xssh.UnknownChannelType, "no")
			continue
		}
		ch, creqs, err := nc.Accept()
		if err != nil {
			return
		}
		go func() {
			for r := range creqs {
				if r.Type == "exec" {
					cmd := string(r.Payload[4:])
					tgt.mu.Lock()
					tgt.commands = append(tgt.commands, cmd)
					tgt.mu.Unlock()
					io.WriteString(ch, "ran: "+cmd+"\n")
					r.Reply(true, nil)
					ch.SendRequest("exit-status", false, []byte{0, 0, 0, 0})
					ch.Close()
				} else {
					r.Reply(false, nil)
				}
			}
		}()
	}
}

// GenKeyPEM returns a fresh ed25519 private key in OpenSSH PEM form and its
// public key for authorizing on a target.
func GenKeyPEM(t *testing.T) ([]byte, xssh.PublicKey) {
	t.Helper()
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	blk, err := xssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatal(err)
	}
	pemBytes := encodePEM(blk)
	signer, _ := xssh.ParsePrivateKey(pemBytes)
	return pemBytes, signer.PublicKey()
}

func encodePEM(blk *pem.Block) []byte { return pem.EncodeToMemory(blk) }

// waitTCP blocks until addr accepts a connection or a short deadline passes.
func waitTCP(t *testing.T, addr string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if c, err := net.Dial("tcp", addr); err == nil {
			c.Close()
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("address %s never became ready", addr)
}

func freeAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().String()
}
