package test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"testing"

	"github.com/derekwingard/secret-agent/internal/config"
	"github.com/derekwingard/secret-agent/internal/mockapi"
	"github.com/derekwingard/secret-agent/internal/sshmed"
)

const realAPIKey = "sk-live-E2E-ACCEPTANCE-4d8c1b"

// provisionAPIProxy registers an agent, an API secret, and a proxy with the
// given policy; returns the agent token and proxy token.
func provisionAPIProxy(t *testing.T, b *Broker, targetBase string, methods, paths []string) (agentTok, proxyTok, proxyID string) {
	t.Helper()
	code, ag := b.Admin(t, "POST", "/agents", map[string]any{})
	if code != 200 {
		t.Fatalf("register agent: %d", code)
	}
	agentID := ag["id"].(string)
	agentTok = ag["token"].(string)

	_, sec := b.Admin(t, "POST", "/secrets/api", map[string]any{
		"value": realAPIKey, "header_name": "Authorization", "header_tmpl": "Bearer %s", "target_base": targetBase,
	})
	secID := sec["id"].(string)

	_, px := b.Admin(t, "POST", "/proxies", map[string]any{
		"agent_id": agentID, "secret_id": secID, "type": "api_key",
		"allowed_methods": methods, "allowed_paths": paths, "ttl_seconds": 3600,
	})
	return agentTok, px["token"].(string), px["id"].(string)
}

func egressGet(t *testing.T, base, path, token string) (int, string) {
	t.Helper()
	req, _ := http.NewRequestWithContext(context.Background(), "GET", base+path, nil)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var sb strings.Builder
	buf := make([]byte, 4096)
	for {
		n, err := resp.Body.Read(buf)
		sb.Write(buf[:n])
		if err != nil {
			break
		}
	}
	return resp.StatusCode, sb.String()
}

func noKey(t *testing.T, where, s string) {
	t.Helper()
	if strings.Contains(s, realAPIKey) || strings.Contains(s, "sk-live") {
		t.Fatalf("real key leaked in %s: %s", where, s)
	}
}

// AC1: API call through the broker succeeds; real key absent from the response.
func TestAC1_API_Success_NoKeyLeak(t *testing.T) {
	b := BootBroker(t)
	up := StartMock(t, realAPIKey)
	_, proxyTok, _ := provisionAPIProxy(t, b, up.URL, []string{"GET"}, []string{"/verify"})

	status, body := egressGet(t, b.EgressURL, "/verify", proxyTok)
	if status != 200 {
		t.Fatalf("status=%d body=%s", status, body)
	}
	if !strings.Contains(body, `"authenticated":true`) {
		t.Fatalf("not authenticated: %s", body)
	}
	if !strings.Contains(body, mockapi.Fingerprint(realAPIKey)) {
		t.Fatalf("wrong/absent fingerprint: %s", body)
	}
	noKey(t, "response body", body)
	noKey(t, "audit log", readFile(t, b.AuditPath))
}

// AC1 redaction corollary: an echoed key is stripped before the agent sees it.
func TestAC1_API_RedactsEchoedKey(t *testing.T) {
	b := BootBroker(t)
	up := StartMock(t, realAPIKey)
	_, proxyTok, _ := provisionAPIProxy(t, b, up.URL, []string{"GET"}, []string{"/echo"})
	status, body := egressGet(t, b.EgressURL, "/echo", proxyTok)
	if status != 200 {
		t.Fatalf("status=%d", status)
	}
	if !strings.Contains(body, "Authorization") {
		t.Fatalf("echo did not reflect headers: %s", body)
	}
	noKey(t, "echo body", body)
}

// AC2: SSH to an allowed host succeeds; no private key on the agent side.
func TestAC2_SSH_Success_NoKeyOnAgent(t *testing.T) {
	b := BootBroker(t)
	keyPEM, pub := GenKeyPEM(t)
	tgt := StartSSHTarget(t, pub)
	if err := os.WriteFile(b.KnownHosts, []byte(tgt.HostKeyLine+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	b.Inst.SSHServer().SetHost("web1", tgt.Addr)

	agentTok, proxyTok := provisionSSHProxy(t, b, keyPEM, []string{"web1"}, []string{"deploy"}, "")

	var out, errBuf strings.Builder
	code, err := sshmed.RunClient(b.SSHSocket, agentTok, proxyTok, "web1", "uptime", strings.NewReader(""), &out, &errBuf)
	if err != nil || code != 0 {
		t.Fatalf("ssh failed code=%d err=%v stderr=%s", code, err, errBuf.String())
	}
	if !strings.Contains(out.String(), "ran: uptime") {
		t.Fatalf("command did not run: %q", out.String())
	}
	surface := out.String() + errBuf.String() + readFile(t, b.AuditPath)
	if strings.Contains(surface, "BEGIN OPENSSH PRIVATE KEY") || strings.Contains(surface, string(keyPEM)) {
		t.Fatal("private key material reached the agent side or audit log")
	}
	if tgt.AuthCount() == 0 {
		t.Fatal("target never authenticated")
	}
}

// AC3: API request outside policy denied at the broker, never reaches target.
func TestAC3_API_PolicyDeny(t *testing.T) {
	b := BootBroker(t)
	up := StartMock(t, realAPIKey)
	_, proxyTok, _ := provisionAPIProxy(t, b, up.URL, []string{"GET"}, []string{"/v1/"})
	status, body := egressGet(t, b.EgressURL, "/admin/secrets", proxyTok)
	if status == 200 {
		t.Fatalf("denied request returned 200: %s", body)
	}
	if up.Hits() != 0 {
		t.Fatalf("denied request reached upstream %d times", up.Hits())
	}
	noKey(t, "deny body", body)
}

// AC4: SSH to disallowed host/command denied at broker, never authenticates.
func TestAC4_SSH_PolicyDeny_Host(t *testing.T) {
	b := BootBroker(t)
	keyPEM, pub := GenKeyPEM(t)
	tgt := StartSSHTarget(t, pub)
	_ = os.WriteFile(b.KnownHosts, []byte(tgt.HostKeyLine+"\n"), 0o600)
	b.Inst.SSHServer().SetHost("web1", tgt.Addr)
	agentTok, proxyTok := provisionSSHProxy(t, b, keyPEM, []string{"web2"}, []string{"deploy"}, "")

	var out, errBuf strings.Builder
	code, _ := sshmed.RunClient(b.SSHSocket, agentTok, proxyTok, "web1", "uptime", strings.NewReader(""), &out, &errBuf)
	if code == 0 {
		t.Fatal("disallowed host succeeded")
	}
	if tgt.AuthCount() != 0 {
		t.Fatalf("denied host authenticated to target: %d", tgt.AuthCount())
	}
}

func TestAC4_SSH_PolicyDeny_ForcedCommand(t *testing.T) {
	b := BootBroker(t)
	keyPEM, pub := GenKeyPEM(t)
	tgt := StartSSHTarget(t, pub)
	_ = os.WriteFile(b.KnownHosts, []byte(tgt.HostKeyLine+"\n"), 0o600)
	b.Inst.SSHServer().SetHost("web1", tgt.Addr)
	agentTok, proxyTok := provisionSSHProxy(t, b, keyPEM, []string{"web1"}, []string{"deploy"}, "uptime")

	var out, errBuf strings.Builder
	code, _ := sshmed.RunClient(b.SSHSocket, agentTok, proxyTok, "web1", "rm -rf /", strings.NewReader(""), &out, &errBuf)
	if code == 0 {
		t.Fatal("forced-command policy allowed a different command")
	}
	if tgt.AuthCount() != 0 {
		t.Fatal("forced-command denial reached the target")
	}
}

// AC5: revoked proxy fails closed; underlying key still works.
func TestAC5_Revocation_API(t *testing.T) {
	b := BootBroker(t)
	up := StartMock(t, realAPIKey)
	_, proxyTok, proxyID := provisionAPIProxy(t, b, up.URL, []string{"GET"}, []string{"/verify"})

	if status, _ := egressGet(t, b.EgressURL, "/verify", proxyTok); status != 200 {
		t.Fatal("pre-revoke failed")
	}
	if code, _ := b.Admin(t, "DELETE", "/proxies/"+proxyID, nil); code != 200 {
		t.Fatalf("revoke failed: %d", code)
	}
	if status, _ := egressGet(t, b.EgressURL, "/verify", proxyTok); status == 200 {
		t.Fatal("revoked proxy still worked")
	}
	// The underlying key still authenticates directly at the upstream.
	req, _ := http.NewRequest("GET", up.URL+"/verify", nil)
	req.Header.Set("Authorization", "Bearer "+realAPIKey)
	resp, _ := http.DefaultClient.Do(req)
	if resp.StatusCode != 200 {
		t.Fatal("revocation altered the underlying key")
	}
	resp.Body.Close()
}

func TestAC5_Revocation_SSH(t *testing.T) {
	b := BootBroker(t)
	keyPEM, pub := GenKeyPEM(t)
	tgt := StartSSHTarget(t, pub)
	_ = os.WriteFile(b.KnownHosts, []byte(tgt.HostKeyLine+"\n"), 0o600)
	b.Inst.SSHServer().SetHost("web1", tgt.Addr)
	p := provisionSSHFull(t, b, keyPEM, []string{"web1"}, []string{"deploy"}, "")

	var o1, e1 strings.Builder
	if code, _ := sshmed.RunClient(b.SSHSocket, p.AgentToken, p.ProxyToken, "web1", "uptime", strings.NewReader(""), &o1, &e1); code != 0 {
		t.Fatalf("pre-revoke ssh failed: %s", e1.String())
	}
	if code, _ := b.Admin(t, "DELETE", "/proxies/"+p.ProxyID, nil); code != 200 {
		t.Fatalf("revoke failed: %d", code)
	}
	var o2, e2 strings.Builder
	if code, _ := sshmed.RunClient(b.SSHSocket, p.AgentToken, p.ProxyToken, "web1", "uptime", strings.NewReader(""), &o2, &e2); code == 0 {
		t.Fatal("revoked SSH proxy still ran")
	}
	// The underlying key still authorizes on the target (revocation didn't touch it).
	if tgt.AuthCount() == 0 {
		t.Fatal("target never authenticated even pre-revoke")
	}
}

// AC6: rotating the real key keeps the SAME proxy working without reissue. The
// upstream accepts only the rotated key; the secret starts with a stale key so
// the proxy fails, then rotation makes the same proxy token succeed.
func TestAC6_Rotation_API(t *testing.T) {
	b := BootBroker(t)
	const correctKey = "sk-live-ROTATED-CORRECT-aa11bb"
	up := StartMock(t, correctKey) // upstream only ever accepts the rotated key

	_, ag := b.Admin(t, "POST", "/agents", map[string]any{})
	agentID := ag["id"].(string)
	_, sec := b.Admin(t, "POST", "/secrets/api", map[string]any{
		"value": "sk-live-STALE-key", "header_name": "Authorization",
		"header_tmpl": "Bearer %s", "target_base": up.URL,
	})
	secID := sec["id"].(string)
	_, px := b.Admin(t, "POST", "/proxies", map[string]any{
		"agent_id": agentID, "secret_id": secID, "type": "api_key",
		"allowed_methods": []string{"GET"}, "allowed_paths": []string{"/verify"}, "ttl_seconds": 3600,
	})
	proxyTok := px["token"].(string)
	proxyID := px["id"].(string)

	// With the stale key, the proxy forwards but the upstream rejects.
	if status, _ := egressGet(t, b.EgressURL, "/verify", proxyTok); status == 200 {
		t.Fatal("stale key unexpectedly authenticated")
	}

	// Rotate the underlying secret to the correct key; the proxy is not reissued.
	if code, _ := b.Admin(t, "POST", "/secrets/"+secID+"/rotate", map[string]any{"value": correctKey}); code != 200 {
		t.Fatalf("rotate failed: %d", code)
	}

	// The SAME proxy token now authenticates — rotation took effect without reissue.
	status, body := egressGet(t, b.EgressURL, "/verify", proxyTok)
	if status != 200 || !strings.Contains(body, `"authenticated":true`) {
		t.Fatalf("post-rotation proxy did not work: status=%d body=%s", status, body)
	}
	if !strings.Contains(body, mockapi.Fingerprint(correctKey)) {
		t.Fatalf("post-rotation fingerprint wrong: %s", body)
	}
	noKey(t, "post-rotation body", body)

	// The proxy id is unchanged: revoking it by the original id still works.
	if code, _ := b.Admin(t, "DELETE", "/proxies/"+proxyID, nil); code != 200 {
		t.Fatalf("proxy id changed across rotation (revoke by original id failed: %d)", code)
	}
}

func TestAC6_Rotation_SSH(t *testing.T) {
	b := BootBroker(t)
	keyPEM, pub := GenKeyPEM(t)
	tgt := StartSSHTarget(t, pub)
	_ = os.WriteFile(b.KnownHosts, []byte(tgt.HostKeyLine+"\n"), 0o600)
	b.Inst.SSHServer().SetHost("web1", tgt.Addr)
	p := provisionSSHFull(t, b, keyPEM, []string{"web1"}, []string{"deploy"}, "")

	var o1, e1 strings.Builder
	if code, _ := sshmed.RunClient(b.SSHSocket, p.AgentToken, p.ProxyToken, "web1", "uptime", strings.NewReader(""), &o1, &e1); code != 0 {
		t.Fatalf("pre-rotation ssh failed: %s", e1.String())
	}

	// Rotate the SSH key to a fresh keypair the OLD target does not authorize.
	newPEM, _ := GenKeyPEM(t)
	if code, _ := b.Admin(t, "POST", "/secrets/"+p.SecretID+"/rotate", map[string]any{"value": string(newPEM)}); code != 200 {
		t.Fatalf("rotate failed: %d", code)
	}
	// Same proxy token, same host: the broker now presents the rotated key, which
	// the old target rejects — proving rotation took effect without reissuing the
	// proxy (its identity is unchanged).
	var o2, e2 strings.Builder
	code, _ := sshmed.RunClient(b.SSHSocket, p.AgentToken, p.ProxyToken, "web1", "uptime", strings.NewReader(""), &o2, &e2)
	if code == 0 {
		t.Fatal("rotated key still authorized by the old target (rotation had no effect)")
	}
}

// AC7: missing required env var → immediate startup failure, no default.
func TestAC7_Config_FailFast(t *testing.T) {
	base := map[string]string{
		"SECRET_AGENT_MASTER_KEY":  base64.StdEncoding.EncodeToString(make([]byte, 32)),
		"SECRET_AGENT_ADMIN_TOKEN": "x",
		"SECRET_AGENT_KNOWN_HOSTS": "/tmp/kh",
	}
	for _, missing := range []string{"SECRET_AGENT_MASTER_KEY", "SECRET_AGENT_ADMIN_TOKEN", "SECRET_AGENT_KNOWN_HOSTS"} {
		t.Run(missing, func(t *testing.T) {
			for k := range base {
				t.Setenv(k, base[k])
			}
			t.Setenv(missing, "")
			if _, err := config.Load(); err == nil {
				t.Fatalf("Load succeeded with %s missing", missing)
			} else if !strings.Contains(err.Error(), missing) {
				t.Fatalf("error %q does not name %s", err, missing)
			}
		})
	}
}

// AC8: store on disk yields no recoverable plaintext.
func TestAC8_Store_AtRest_NoPlaintext(t *testing.T) {
	b := BootBroker(t)
	up := StartMock(t, realAPIKey)
	provisionAPIProxy(t, b, up.URL, []string{"GET"}, []string{"/verify"})

	raw := readFile(t, b.StorePath)
	for _, leak := range []string{
		realAPIKey, "sk-live",
		base64.StdEncoding.EncodeToString([]byte(realAPIKey)),
		`"Secrets"`,
	} {
		if strings.Contains(raw, leak) {
			t.Fatalf("recoverable artifact %q in store file", leak)
		}
	}
}

// AC9: every forwarded/denied op produces an audit record with required fields.
func TestAC9_Audit_FieldsPresent(t *testing.T) {
	b := BootBroker(t)
	up := StartMock(t, realAPIKey)
	_, proxyTok, _ := provisionAPIProxy(t, b, up.URL, []string{"GET"}, []string{"/verify"})
	egressGet(t, b.EgressURL, "/verify", proxyTok) // allow
	egressGet(t, b.EgressURL, "/nope", proxyTok)   // deny (path)

	code, out := b.Admin(t, "GET", "/audit", nil)
	if code != 200 {
		t.Fatalf("audit: %d", code)
	}
	recs, _ := out["records"].([]any)
	if len(recs) < 2 {
		t.Fatalf("expected >=2 audit records, got %d", len(recs))
	}
	sawAllow, sawDeny := false, false
	for _, r := range recs {
		m := r.(map[string]any)
		for _, f := range []string{"AgentID", "ProxyID", "Target", "Decision", "Time"} {
			if _, ok := m[f]; !ok {
				t.Errorf("audit record missing field %q: %v", f, m)
			}
		}
		switch m["Decision"] {
		case "allow":
			sawAllow = true
		case "deny":
			sawDeny = true
		}
	}
	if !sawAllow || !sawDeny {
		t.Fatalf("missing allow(%v)/deny(%v) records", sawAllow, sawDeny)
	}
	raw, _ := json.Marshal(out)
	noKey(t, "audit endpoint", string(raw))
}

// AC10: captured proxy is inert off-broker.
func TestAC10_Inert_API_ReplayRejected(t *testing.T) {
	b := BootBroker(t)
	up := StartMock(t, realAPIKey)
	_, proxyTok, _ := provisionAPIProxy(t, b, up.URL, []string{"GET"}, []string{"/verify"})

	// Replay the proxy token DIRECTLY at the upstream, bypassing the broker.
	req, _ := http.NewRequest("GET", up.URL+"/verify", nil)
	req.Header.Set("Authorization", "Bearer "+proxyTok)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == 200 {
		t.Fatal("proxy token authenticated directly against the upstream (not inert)")
	}
}

func TestAC10_Inert_SSH_NoExtractableKey(t *testing.T) {
	b := BootBroker(t)
	keyPEM, pub := GenKeyPEM(t)
	tgt := StartSSHTarget(t, pub)
	_ = os.WriteFile(b.KnownHosts, []byte(tgt.HostKeyLine+"\n"), 0o600)
	b.Inst.SSHServer().SetHost("web1", tgt.Addr)
	agentTok, proxyTok := provisionSSHProxy(t, b, keyPEM, []string{"web1"}, []string{"deploy"}, "")

	var out, errBuf strings.Builder
	sshmed.RunClient(b.SSHSocket, agentTok, proxyTok, "web1", "uptime", strings.NewReader(""), &out, &errBuf)
	// The proxy token is opaque and yields no key material on the agent surface.
	surface := proxyTok + out.String() + errBuf.String()
	if strings.Contains(surface, "BEGIN") || strings.Contains(surface, "PRIVATE KEY") || strings.Contains(surface, string(keyPEM)) {
		t.Fatal("agent surface contains extractable key material")
	}
}

// --- shared SSH provisioning helpers ---

// sshProvision holds the identifiers a freshly-provisioned SSH proxy yields.
type sshProvision struct {
	AgentToken string
	ProxyToken string
	ProxyID    string
	SecretID   string
}

func provisionSSHFull(t *testing.T, b *Broker, keyPEM []byte, hosts, principals []string, forced string) sshProvision {
	t.Helper()
	_, ag := b.Admin(t, "POST", "/agents", map[string]any{})
	agentID := ag["id"].(string)
	_, sec := b.Admin(t, "POST", "/secrets/ssh", map[string]any{
		"value": string(keyPEM), "ssh_user": principals[0],
	})
	secID := sec["id"].(string)
	_, px := b.Admin(t, "POST", "/proxies", map[string]any{
		"agent_id": agentID, "secret_id": secID, "type": "ssh_key",
		"allowed_hosts": hosts, "allowed_principals": principals,
		"forced_command": forced, "ttl_seconds": 3600,
	})
	return sshProvision{
		AgentToken: ag["token"].(string), ProxyToken: px["token"].(string),
		ProxyID: px["id"].(string), SecretID: secID,
	}
}

// provisionSSHProxy is the common case returning just the two tokens.
func provisionSSHProxy(t *testing.T, b *Broker, keyPEM []byte, hosts, principals []string, forced string) (agentTok, proxyTok string) {
	p := provisionSSHFull(t, b, keyPEM, hosts, principals, forced)
	return p.AgentToken, p.ProxyToken
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return ""
		}
		t.Fatal(err)
	}
	return string(raw)
}
