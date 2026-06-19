package test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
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

// crossProcKey is the real credential. It must be found in NONE of the agent
// child's environment, stdout, stderr, the response body, the audit log, or the
// broker child's stdout/stderr.
const crossProcKey = "sk-live-CROSSPROC-INVARIANT-7e3f9c1d"

// TestCrossProc_AgentNeverSeesKey proves the central invariant at a real OS
// process boundary: the broker runs as one child process, the agent as another,
// and the agent's entire surface is searched for the real key and found clean,
// while the call still authenticates with the correct key fingerprint.
func TestCrossProc_AgentNeverSeesKey(t *testing.T) {
	// 1. Mock upstream holding the real key K (in-process; it returns only a
	//    fingerprint, never K).
	up := StartMock(t, crossProcKey)

	// 2. Build the two real binaries.
	dir := t.TempDir()
	brokerBin := buildCmd(t, dir, "secret-agent", "./cmd/secret-agent")
	agentBin := buildCmd(t, dir, "agentclient", "./test/agentclient")

	// 3. Boot the broker as a SEPARATE process with a known env, capturing its
	//    stdout+stderr.
	master := make([]byte, 32)
	for i := range master {
		master[i] = byte(i*3 + 7)
	}
	kh := filepath.Join(dir, "known_hosts")
	_ = os.WriteFile(kh, []byte(""), 0o600)
	egressAddr := freeAddr(t)
	adminSock := filepath.Join(dir, "admin.sock")
	auditPath := filepath.Join(dir, "audit.log")

	brokerEnv := []string{
		"SECRET_AGENT_MASTER_KEY=" + base64.StdEncoding.EncodeToString(master),
		"SECRET_AGENT_ADMIN_TOKEN=" + AdminToken,
		"SECRET_AGENT_KNOWN_HOSTS=" + kh,
		"SECRET_AGENT_STORE_PATH=" + filepath.Join(dir, "store.enc"),
		"SECRET_AGENT_AUDIT_PATH=" + auditPath,
		"SECRET_AGENT_EGRESS_ADDR=" + egressAddr,
		"SECRET_AGENT_SSH_SOCKET=" + filepath.Join(dir, "ssh.sock"),
		"SECRET_AGENT_ADMIN_SOCKET=" + adminSock,
		"PATH=" + os.Getenv("PATH"),
	}
	// Capture the broker child's stdio to a file (the child writes via its own
	// fd; we read the file afterward), avoiding a concurrent bytes.Buffer.
	brokerLogPath := filepath.Join(dir, "broker.out")
	brokerLog, err := os.Create(brokerLogPath)
	if err != nil {
		t.Fatal(err)
	}
	defer brokerLog.Close()
	brokerCmd := exec.Command(brokerBin, "serve")
	brokerCmd.Env = brokerEnv
	brokerCmd.Stdout = brokerLog
	brokerCmd.Stderr = brokerLog
	if err := brokerCmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = brokerCmd.Process.Kill() })
	waitTCP(t, egressAddr)

	// 4. Provision K and issue a GET-only proxy for /verify over the admin socket.
	adm := adminOverSocket(adminSock)
	_, ag := adm(t, "POST", "/agents", map[string]any{})
	agentID := ag["id"].(string)
	_, sec := adm(t, "POST", "/secrets/api", map[string]any{
		"value": crossProcKey, "header_name": "Authorization",
		"header_tmpl": "Bearer %s", "target_base": up.URL,
	})
	secID := sec["id"].(string)
	_, px := adm(t, "POST", "/proxies", map[string]any{
		"agent_id": agentID, "secret_id": secID, "type": "api_key",
		"allowed_methods": []string{"GET"}, "allowed_paths": []string{"/verify"}, "ttl_seconds": 3600,
	})
	proxyTok := px["token"].(string)

	// 5. Spawn the agent as a SEPARATE process whose env is built from scratch
	//    and contains ONLY the broker egress URL and the proxy token — never K.
	childEnv := []string{
		"API_BASE=http://" + egressAddr,
		"API_TOKEN=" + proxyTok,
		"PATH=" + os.Getenv("PATH"),
	}
	var childOut, childErr bytes.Buffer
	agentCmd := exec.Command(agentBin)
	agentCmd.Env = childEnv
	agentCmd.Stdout = &childOut
	agentCmd.Stderr = &childErr
	runErr := agentCmd.Run()

	stdout := childOut.String()
	stderr := childErr.String()

	// 6a. The child exited 0 and got authenticated success.
	if runErr != nil {
		t.Fatalf("agent child failed: %v\nstdout=%s\nstderr=%s", runErr, stdout, stderr)
	}
	if !strings.Contains(stdout, `"authenticated":true`) {
		t.Fatalf("agent did not authenticate; stdout=%s", stdout)
	}
	// 6b. The correct key went through (fingerprint matches K).
	if !strings.Contains(stdout, mockapi.Fingerprint(crossProcKey)) {
		t.Fatalf("agent response missing correct-key fingerprint; stdout=%s", stdout)
	}

	// 6c. K appears in NONE of: child env, child stdout, child stderr, response
	//     body, audit log, broker stdout/stderr.
	auditLog := readFile(t, auditPath)
	// Flush is implicit: the child writes directly to the file's fd. Read it back.
	brokerStdio := readFile(t, brokerLogPath)
	surfaces := map[string]string{
		"child environment":    strings.Join(childEnv, "\n"),
		"child stdout":         stdout,
		"child stderr":         stderr,
		"response body":        stdout, // body is printed into stdout by agentclient
		"audit log":            auditLog,
		"broker stdout/stderr": brokerStdio,
	}
	for where, s := range surfaces {
		if strings.Contains(s, crossProcKey) {
			t.Fatalf("CENTRAL INVARIANT VIOLATED: real key found in %s:\n%s", where, s)
		}
	}
	// Defense in depth: the agent process environment must not carry the key
	// under ANY variable. We constructed childEnv ourselves, but assert it.
	for _, kv := range childEnv {
		if strings.Contains(kv, crossProcKey) {
			t.Fatalf("real key present in a child env var: %s", kv)
		}
	}

	// 7. Replay check (AC10): the proxy token sent DIRECTLY to the upstream,
	//    bypassing the broker, must be rejected.
	req, _ := http.NewRequest("GET", up.URL+"/verify", nil)
	req.Header.Set("Authorization", "Bearer "+proxyTok)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == 200 {
		t.Fatal("AC10 violated: proxy token authenticated directly against the upstream")
	}

	// Audit must record the forwarded operation (proof the broker handled it).
	if !strings.Contains(auditLog, "allow") {
		t.Fatalf("no allow record in audit log:\n%s", auditLog)
	}
}

// buildCmd compiles a package to dir/name and returns the binary path.
func buildCmd(t *testing.T, dir, name, pkg string) string {
	t.Helper()
	// Build from the repo root (one level up from test/).
	bin := filepath.Join(dir, name)
	cmd := exec.Command("go", "build", "-o", bin, pkg)
	cmd.Dir = repoRoot(t)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build %s: %v\n%s", pkg, err, out)
	}
	return bin
}

func repoRoot(t *testing.T) string {
	t.Helper()
	wd, err := os.Getwd() // .../secret-agent/test
	if err != nil {
		t.Fatal(err)
	}
	return filepath.Dir(wd)
}

// adminOverSocket returns an admin caller bound to a unix socket path.
func adminOverSocket(sock string) func(t *testing.T, method, path string, body any) (int, map[string]any) {
	hc := &http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", sock)
		},
	}}
	return func(t *testing.T, method, path string, body any) (int, map[string]any) {
		t.Helper()
		var rdr io.Reader
		if body != nil {
			raw, _ := json.Marshal(body)
			rdr = bytes.NewReader(raw)
		}
		req, _ := http.NewRequest(method, "http://admin"+path, rdr)
		req.Header.Set("Authorization", "Bearer "+AdminToken)
		// Retry briefly: the broker child may take a moment to bind the socket.
		var resp *http.Response
		var err error
		deadline := time.Now().Add(3 * time.Second)
		for {
			resp, err = hc.Do(req)
			if err == nil || time.Now().After(deadline) {
				break
			}
			time.Sleep(20 * time.Millisecond)
			if body != nil {
				raw, _ := json.Marshal(body)
				req.Body = io.NopCloser(bytes.NewReader(raw))
			}
		}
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
}
