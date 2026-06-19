package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/derekwingard/secret-agent/internal/mockapi"
)

const smokeRealKey = "sk-live-CLI-SMOKE-3e91fa"

// buildBinary compiles the secret-agent binary once for the test.
func buildBinary(t *testing.T) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "secret-agent")
	out, err := exec.Command("go", "build", "-o", bin, ".").CombinedOutput()
	if err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	return bin
}

// brokerEnv is the environment all subcommands share.
func smokeEnv(t *testing.T, dir, egress string) []string {
	t.Helper()
	master := make([]byte, 32)
	for i := range master {
		master[i] = byte(i + 21)
	}
	kh := filepath.Join(dir, "known_hosts")
	_ = os.WriteFile(kh, []byte(""), 0o600)
	return []string{
		"SECRET_AGENT_MASTER_KEY=" + base64.StdEncoding.EncodeToString(master),
		"SECRET_AGENT_ADMIN_TOKEN=cli-admin-token",
		"SECRET_AGENT_KNOWN_HOSTS=" + kh,
		"SECRET_AGENT_STORE_PATH=" + filepath.Join(dir, "store.enc"),
		"SECRET_AGENT_AUDIT_PATH=" + filepath.Join(dir, "audit.log"),
		"SECRET_AGENT_EGRESS_ADDR=" + egress,
		"SECRET_AGENT_SSH_SOCKET=" + filepath.Join(dir, "ssh.sock"),
		"SECRET_AGENT_ADMIN_SOCKET=" + filepath.Join(dir, "admin.sock"),
		"PATH=" + os.Getenv("PATH"),
	}
}

func freeAddr(t *testing.T) string {
	t.Helper()
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	defer ln.Close()
	return ln.Addr().String()
}

func run(t *testing.T, bin string, env []string, args ...string) (string, string, int) {
	t.Helper()
	cmd := exec.Command(bin, args...)
	cmd.Env = env
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	err := cmd.Run()
	code := 0
	if ee, ok := err.(*exec.ExitError); ok {
		code = ee.ExitCode()
	} else if err != nil {
		t.Fatalf("run %v: %v", args, err)
	}
	return out.String(), errb.String(), code
}

// TestCLI_Farm exercises the full provisioning + use flow through the binary.
func TestCLI_EndToEnd(t *testing.T) {
	bin := buildBinary(t)
	dir := t.TempDir()
	egress := freeAddr(t)
	env := smokeEnv(t, dir, egress)

	// Upstream mock.
	up := startMock(t, smokeRealKey)

	// Start the broker via `serve`.
	serveCmd := exec.Command(bin, "serve")
	serveCmd.Env = env
	var serveOut bytes.Buffer
	serveCmd.Stdout, serveCmd.Stderr = &serveOut, &serveOut
	if err := serveCmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = serveCmd.Process.Kill() })
	waitTCP(t, egress)

	// register-agent
	out, _, code := run(t, bin, env, "register-agent")
	if code != 0 {
		t.Fatalf("register-agent exit %d: %s", code, out)
	}
	agent := parse(t, out)
	agentID := agent["id"].(string)
	agentTok := agent["token"].(string)
	if agentTok == "" {
		t.Fatal("no agent token")
	}

	// provision-api
	out, _, code = run(t, bin, env, "provision-api", "--value", smokeRealKey, "--target-base", up)
	if code != 0 {
		t.Fatalf("provision-api exit %d: %s", code, out)
	}
	secID := parse(t, out)["id"].(string)

	// The real key must NOT appear in the provisioning command's stdout.
	if strings.Contains(out, smokeRealKey) {
		t.Fatal("provision-api echoed the real key")
	}

	// issue
	out, _, code = run(t, bin, env, "issue", "--agent", agentID, "--secret", secID,
		"--type", "api_key", "--methods", "GET", "--paths", "/verify", "--ttl", "3600")
	if code != 0 {
		t.Fatalf("issue exit %d: %s", code, out)
	}
	proxyTok := parse(t, out)["token"].(string)
	proxyID := parse(t, out)["id"].(string)

	// Use the proxy through the egress port (as the agent would).
	if body := egressGet(t, egress, "/verify", proxyTok); !strings.Contains(body, `"authenticated":true`) {
		t.Fatalf("egress call not authenticated: %s", body)
	} else if strings.Contains(body, smokeRealKey) {
		t.Fatal("real key leaked through egress")
	} else if !strings.Contains(body, mockapi.Fingerprint(smokeRealKey)) {
		t.Fatalf("fingerprint missing: %s", body)
	}

	// audit shows records, no key.
	out, _, code = run(t, bin, env, "audit")
	if code != 0 {
		t.Fatalf("audit exit %d: %s", code, out)
	}
	if !strings.Contains(out, "allow") {
		t.Fatalf("audit missing allow record: %s", out)
	}
	if strings.Contains(out, smokeRealKey) {
		t.Fatal("audit leaked the real key")
	}

	// revoke makes it fail closed.
	if _, _, code = run(t, bin, env, "revoke", "--id", proxyID); code != 0 {
		t.Fatalf("revoke failed: %d", code)
	}
	if body := egressGet(t, egress, "/verify", proxyTok); strings.Contains(body, `"authenticated":true`) {
		t.Fatal("revoked proxy still worked")
	}
}

// Admin subcommands fail without the admin token.
func TestCLI_AdminRequiresToken(t *testing.T) {
	bin := buildBinary(t)
	env := []string{"PATH=" + os.Getenv("PATH"), "SECRET_AGENT_ADMIN_SOCKET=/nonexistent.sock"}
	_, errb, code := run(t, bin, env, "register-agent")
	if code == 0 {
		t.Fatal("register-agent succeeded without admin token")
	}
	if !strings.Contains(errb, "SECRET_AGENT_ADMIN_TOKEN") {
		t.Fatalf("error did not mention the missing token: %s", errb)
	}
}

// serve fails fast when a required env var is missing.
func TestCLI_ServeFailFast(t *testing.T) {
	bin := buildBinary(t)
	env := []string{"PATH=" + os.Getenv("PATH")} // no master key
	_, errb, code := run(t, bin, env, "serve")
	if code == 0 {
		t.Fatal("serve started without required env")
	}
	if !strings.Contains(errb, "SECRET_AGENT_MASTER_KEY") {
		t.Fatalf("fail-fast error did not name the var: %s", errb)
	}
}

// --- helpers ---

func parse(t *testing.T, s string) map[string]any {
	t.Helper()
	m := map[string]any{}
	if err := json.Unmarshal([]byte(s), &m); err != nil {
		t.Fatalf("bad JSON output %q: %v", s, err)
	}
	return m
}

func startMock(t *testing.T, key string) string {
	t.Helper()
	h := mockapi.Handler(mockapi.Config{RealKey: key, HeaderName: "Authorization", HeaderTmpl: "Bearer %s"})
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	srv := &http.Server{Handler: h}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })
	return "http://" + ln.Addr().String()
}

func waitTCP(t *testing.T, addr string) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if c, err := net.Dial("tcp", addr); err == nil {
			c.Close()
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("address %s never became ready", addr)
}

func egressGet(t *testing.T, addr, path, token string) string {
	t.Helper()
	req, _ := http.NewRequestWithContext(context.Background(), "GET", "http://"+addr+path, nil)
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var b bytes.Buffer
	_, _ = b.ReadFrom(resp.Body)
	return b.String()
}
