package broker

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/derekwingard/secret-agent/internal/config"
	"github.com/derekwingard/secret-agent/internal/mockapi"
	"github.com/derekwingard/secret-agent/internal/sshmed"
	xssh "golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

const adminToken = "admin-secret-token"
const realAPIKey = "sk-live-BROKER-E2E-7c2f9a"

func freePort(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().String()
}

type brokerEnv struct {
	cfg       *config.Config
	egressURL string
	adminSock string
	sshSock   string
	auditPath string
	broker    *Broker
}

func bootBroker(t *testing.T) *brokerEnv {
	t.Helper()
	dir := t.TempDir()
	master := make([]byte, 32)
	for i := range master {
		master[i] = byte(i + 11)
	}
	// Empty known_hosts is fine until an SSH dial happens; SSH tests overwrite it.
	khPath := filepath.Join(dir, "known_hosts")
	if err := os.WriteFile(khPath, []byte(""), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{
		MasterKey:   master,
		AdminToken:  adminToken,
		KnownHosts:  khPath,
		StorePath:   filepath.Join(dir, "store.enc"),
		AuditPath:   filepath.Join(dir, "audit.log"),
		EgressAddr:  freePort(t),
		SSHSocket:   filepath.Join(dir, "ssh.sock"),
		AdminSocket: filepath.Join(dir, "admin.sock"),
	}
	b, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	go func() { _ = b.Run(ctx) }()
	t.Cleanup(cancel)

	env := &brokerEnv{
		cfg: cfg, egressURL: "http://" + cfg.EgressAddr,
		adminSock: cfg.AdminSocket, sshSock: cfg.SSHSocket,
		auditPath: cfg.AuditPath, broker: b,
	}
	env.waitReady(t)
	return env
}

func (e *brokerEnv) waitReady(t *testing.T) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		// admin socket reachable?
		c, err := net.Dial("unix", e.adminSock)
		if err == nil {
			c.Close()
			// egress port reachable?
			if tc, err := net.Dial("tcp", e.cfg.EgressAddr); err == nil {
				tc.Close()
				return
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("broker did not become ready")
}

// adminClient performs an admin request over the unix socket.
func (e *brokerEnv) admin(t *testing.T, method, path string, body any, token string) (int, map[string]any) {
	t.Helper()
	hc := &http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", e.adminSock)
		},
	}}
	var rdr io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rdr = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, "http://admin"+path, rdr)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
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

// provisionAPI registers an agent, an API secret, and a proxy; returns agent
// token and proxy token.
func (e *brokerEnv) provisionAPI(t *testing.T, targetBase string, methods, paths []string) (agentTok, proxyTok string) {
	t.Helper()
	code, ag := e.admin(t, "POST", "/agents", map[string]any{}, adminToken)
	if code != http.StatusOK {
		t.Fatalf("register agent: %d %v", code, ag)
	}
	agentID := ag["id"].(string)
	agentTok = ag["token"].(string)

	code, sec := e.admin(t, "POST", "/secrets/api", map[string]any{
		"value": realAPIKey, "header_name": "Authorization",
		"header_tmpl": "Bearer %s", "target_base": targetBase,
	}, adminToken)
	if code != http.StatusOK {
		t.Fatalf("provision api: %d %v", code, sec)
	}
	secID := sec["id"].(string)

	code, px := e.admin(t, "POST", "/proxies", map[string]any{
		"agent_id": agentID, "secret_id": secID, "type": "api_key",
		"allowed_methods": methods, "allowed_paths": paths, "ttl_seconds": 3600,
	}, adminToken)
	if code != http.StatusOK {
		t.Fatalf("issue proxy: %d %v", code, px)
	}
	proxyTok = px["token"].(string)
	return agentTok, proxyTok
}

// AC1 end-to-end through the real egress listener.
func TestBroker_API_EndToEnd(t *testing.T) {
	var hits int
	up := startCountingUpstream(t, &hits)
	e := bootBroker(t)
	_, proxyTok := e.provisionAPI(t, up, []string{"GET"}, []string{"/verify"})

	req, _ := http.NewRequest("GET", e.egressURL+"/verify", nil)
	req.Header.Set("Authorization", "Bearer "+proxyTok)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 {
		t.Fatalf("status %d body %s", resp.StatusCode, body)
	}
	if !strings.Contains(string(body), `"authenticated":true`) {
		t.Fatalf("not authenticated: %s", body)
	}
	if !strings.Contains(string(body), mockapi.Fingerprint(realAPIKey)) {
		t.Fatalf("fingerprint missing: %s", body)
	}
	if strings.Contains(string(body), realAPIKey) {
		t.Fatal("real key leaked in egress response")
	}
}

// AC3 end-to-end: policy deny at the broker, upstream never hit.
func TestBroker_API_PolicyDeny_EndToEnd(t *testing.T) {
	var hits int
	up := startCountingUpstream(t, &hits)
	e := bootBroker(t)
	_, proxyTok := e.provisionAPI(t, up, []string{"GET"}, []string{"/v1/"})

	req, _ := http.NewRequest("GET", e.egressURL+"/admin/x", nil)
	req.Header.Set("Authorization", "Bearer "+proxyTok)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == 200 {
		t.Fatal("policy-denied request returned 200")
	}
	if hits != 0 {
		t.Fatalf("denied request reached upstream %d times", hits)
	}
}

// Admin endpoints reject a missing/wrong admin token (the agent cannot provision).
func TestBroker_Admin_RequiresToken(t *testing.T) {
	e := bootBroker(t)
	code, _ := e.admin(t, "POST", "/agents", map[string]any{}, "")
	if code == http.StatusOK {
		t.Fatal("admin accepted a missing token")
	}
	code, _ = e.admin(t, "POST", "/agents", map[string]any{}, "wrong-token")
	if code == http.StatusOK {
		t.Fatal("admin accepted a wrong token")
	}
}

// AC9: the audit endpoint returns records for forwarded operations.
func TestBroker_Audit_Endpoint(t *testing.T) {
	var hits int
	up := startCountingUpstream(t, &hits)
	e := bootBroker(t)
	_, proxyTok := e.provisionAPI(t, up, []string{"GET"}, []string{"/verify"})
	req, _ := http.NewRequest("GET", e.egressURL+"/verify", nil)
	req.Header.Set("Authorization", "Bearer "+proxyTok)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()

	code, out := e.admin(t, "GET", "/audit", nil, adminToken)
	if code != http.StatusOK {
		t.Fatalf("audit endpoint: %d", code)
	}
	recs, ok := out["records"].([]any)
	if !ok || len(recs) == 0 {
		t.Fatalf("no audit records returned: %v", out)
	}
	raw, _ := json.Marshal(out)
	if strings.Contains(string(raw), realAPIKey) {
		t.Fatal("audit endpoint leaked the real key")
	}
}

// AC5: revoke via admin makes the proxy fail closed; the secret still works.
func TestBroker_Revoke_EndToEnd(t *testing.T) {
	var hits int
	up := startCountingUpstream(t, &hits)
	e := bootBroker(t)

	code, ag := e.admin(t, "POST", "/agents", map[string]any{}, adminToken)
	_ = code
	agentID := ag["id"].(string)
	_, sec := e.admin(t, "POST", "/secrets/api", map[string]any{
		"value": realAPIKey, "header_name": "Authorization", "header_tmpl": "Bearer %s", "target_base": up,
	}, adminToken)
	secID := sec["id"].(string)
	_, px := e.admin(t, "POST", "/proxies", map[string]any{
		"agent_id": agentID, "secret_id": secID, "type": "api_key",
		"allowed_methods": []string{"GET"}, "allowed_paths": []string{"/verify"}, "ttl_seconds": 3600,
	}, adminToken)
	proxyTok := px["token"].(string)
	proxyID := px["id"].(string)

	// Works before revoke.
	doGet := func() int {
		req, _ := http.NewRequest("GET", e.egressURL+"/verify", nil)
		req.Header.Set("Authorization", "Bearer "+proxyTok)
		r, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		r.Body.Close()
		return r.StatusCode
	}
	if doGet() != 200 {
		t.Fatal("pre-revoke request failed")
	}
	if code, _ := e.admin(t, "DELETE", "/proxies/"+proxyID, nil, adminToken); code != http.StatusOK {
		t.Fatalf("revoke failed: %d", code)
	}
	if doGet() == 200 {
		t.Fatal("revoked proxy still worked")
	}
	// The underlying secret still authenticates directly.
	if mockGet(t, up, realAPIKey) != 200 {
		t.Fatal("revocation altered the underlying key")
	}
}

// --- SSH end-to-end through the real ssh-control socket ---

func TestBroker_SSH_EndToEnd(t *testing.T) {
	keyPEM, pub := genKeyPEM(t)
	target, hostLine := startSSHTarget(t, pub)

	e := bootBroker(t)
	// Pin the target's host key in the broker's known_hosts and register the
	// logical host mapping on the live SSH server.
	if err := os.WriteFile(e.cfg.KnownHosts, []byte(hostLine+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	e.broker.SSHServer().SetHost("web1", target)

	code, ag := e.admin(t, "POST", "/agents", map[string]any{}, adminToken)
	_ = code
	agentID := ag["id"].(string)
	agentTok := ag["token"].(string)
	_, sec := e.admin(t, "POST", "/secrets/ssh", map[string]any{
		"value": string(keyPEM), "ssh_user": "deploy",
	}, adminToken)
	secID := sec["id"].(string)
	_, px := e.admin(t, "POST", "/proxies", map[string]any{
		"agent_id": agentID, "secret_id": secID, "type": "ssh_key",
		"allowed_hosts": []string{"web1"}, "allowed_principals": []string{"deploy"}, "ttl_seconds": 3600,
	}, adminToken)
	proxyTok := px["token"].(string)

	var out, errBuf strings.Builder
	rc, err := sshmed.RunClient(e.sshSock, agentTok, proxyTok, "web1", "uptime", strings.NewReader(""), &out, &errBuf)
	if err != nil {
		t.Fatalf("RunClient: %v stderr=%s", err, errBuf.String())
	}
	if rc != 0 {
		t.Fatalf("ssh exit=%d stderr=%s", rc, errBuf.String())
	}
	if !strings.Contains(out.String(), "ran: uptime") {
		t.Fatalf("command did not run: %q", out.String())
	}
	if strings.Contains(out.String()+errBuf.String(), "BEGIN OPENSSH PRIVATE KEY") {
		t.Fatal("private key leaked to agent side")
	}
	_ = target
}

// --- helpers: counting upstream + in-process SSH target ---

func startCountingUpstream(t *testing.T, hits *int) string {
	t.Helper()
	h := mockapi.Handler(mockapi.Config{RealKey: realAPIKey, HeaderName: "Authorization", HeaderTmpl: "Bearer %s"})
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		*hits++
		h.ServeHTTP(w, r)
	})}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })
	return "http://" + ln.Addr().String()
}

func mockGet(t *testing.T, base, key string) int {
	t.Helper()
	req, _ := http.NewRequest("GET", base+"/verify", nil)
	req.Header.Set("Authorization", "Bearer "+key)
	r, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	r.Body.Close()
	return r.StatusCode
}

func genKeyPEM(t *testing.T) ([]byte, xssh.PublicKey) {
	t.Helper()
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	blk, err := xssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatal(err)
	}
	pemBytes := pem.EncodeToMemory(blk)
	signer, _ := xssh.ParsePrivateKey(pemBytes)
	return pemBytes, signer.PublicKey()
}

// startSSHTarget returns the dial address and a known_hosts line pinning it.
func startSSHTarget(t *testing.T, authorized xssh.PublicKey) (addr, hostLine string) {
	t.Helper()
	_, hostPriv, _ := ed25519.GenerateKey(rand.Reader)
	hostSigner, _ := xssh.NewSignerFromKey(hostPriv)
	cfg := &xssh.ServerConfig{
		PublicKeyCallback: func(c xssh.ConnMetadata, pub xssh.PublicKey) (*xssh.Permissions, error) {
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
	addr = ln.Addr().String()
	host, port, _ := net.SplitHostPort(addr)
	hostLine = knownhosts.Line([]string{fmt.Sprintf("[%s]:%s", host, port)}, hostSigner.PublicKey())
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go serveTarget(c, cfg)
		}
	}()
	t.Cleanup(func() { ln.Close() })
	return addr, hostLine
}

func serveTarget(nConn net.Conn, cfg *xssh.ServerConfig) {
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
					io.WriteString(ch, "ran: "+cmd+"\n")
					r.Reply(true, nil)
					payload := []byte{0, 0, 0, 0}
					ch.SendRequest("exit-status", false, payload)
					ch.Close()
				} else {
					r.Reply(false, nil)
				}
			}
		}()
	}
}
