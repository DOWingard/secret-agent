package egress

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/derekwingard/secret-agent/internal/audit"
	"github.com/derekwingard/secret-agent/internal/crypto"
	"github.com/derekwingard/secret-agent/internal/mockapi"
	"github.com/derekwingard/secret-agent/internal/policy"
	"github.com/derekwingard/secret-agent/internal/proxy"
	"github.com/derekwingard/secret-agent/internal/store"
)

const realKey = "sk-live-EGRESS-SECRET-9b2d7e"

func master() []byte {
	k := make([]byte, 32)
	for i := range k {
		k[i] = byte(i + 3)
	}
	return k
}

type fixture struct {
	handler  *Handler
	store    *store.Store
	auditLog *audit.Logger
	auditDir string
	upstream *httptest.Server
}

// setup builds a mock upstream + store + egress handler and returns a proxy
// token bound to the given policy. hitCount tracks upstream requests.
func setup(t *testing.T, pol policy.Policy, hitCount *int32) (*fixture, string) {
	t.Helper()
	dir := t.TempDir()

	up := httptest.NewServer(countingMiddleware(hitCount, mockapi.Handler(mockapi.Config{
		RealKey: realKey, HeaderName: "Authorization", HeaderTmpl: "Bearer %s",
	})))
	t.Cleanup(up.Close)

	s, err := store.Open(filepath.Join(dir, "store.enc"), master())
	if err != nil {
		t.Fatal(err)
	}
	err = s.Write(func(db *store.DB) error {
		db.Secrets["sec-1"] = store.Secret{
			ID: "sec-1", Type: store.SecretAPIKey, Value: []byte(realKey),
			HeaderName: "Authorization", HeaderTmpl: "Bearer %s",
			TargetBase: up.URL, UpdatedAt: time.Now(),
		}
		db.Agents["agent-1"] = store.Agent{ID: "agent-1", TokenHash: crypto.HashToken("a")}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	token, _, err := proxy.Issue(s, proxy.IssueParams{
		AgentID: "agent-1", SecretID: "sec-1", Type: store.SecretAPIKey,
		Policy: pol, TTL: time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}

	lg, err := audit.Open(filepath.Join(dir, "audit.log"))
	if err != nil {
		t.Fatal(err)
	}
	h := New(s, lg, policy.NewLimiter())
	return &fixture{handler: h, store: s, auditLog: lg, auditDir: dir, upstream: up}, token
}

func countingMiddleware(n *int32, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(n, 1)
		next.ServeHTTP(w, r)
	})
}

func doRequest(t *testing.T, h *Handler, method, target, token string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, target, nil)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

// AC1: a request through the broker reaches the upstream authenticated, and the
// real key appears nowhere in the response returned to the agent.
func TestAPI_Success_NoKeyLeak(t *testing.T) {
	var hits int32
	fx, token := setup(t, policy.Policy{AllowedMethods: []string{"GET"}, AllowedPaths: []string{"/verify"}}, &hits)

	rec := doRequest(t, fx.handler, "GET", "http://broker/verify", token)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	if !strings.Contains(body, `"authenticated":true`) {
		t.Fatalf("upstream not authenticated; body = %s", body)
	}
	if !strings.Contains(body, mockapi.Fingerprint(realKey)) {
		t.Fatalf("correct-key fingerprint missing from body = %s", body)
	}
	assertNoKey(t, "response body", body)
	assertNoKey(t, "response headers", headerDump(rec.Header()))
	if hits != 1 {
		t.Fatalf("upstream hit count = %d, want 1", hits)
	}
}

// Redaction: even when the upstream echoes the injected auth header, the broker
// strips the real key before returning the response to the agent.
func TestAPI_RedactsEchoedKey(t *testing.T) {
	var hits int32
	fx, token := setup(t, policy.Policy{AllowedMethods: []string{"GET"}, AllowedPaths: []string{"/echo"}}, &hits)

	rec := doRequest(t, fx.handler, "GET", "http://broker/echo", token)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
	body := rec.Body.String()
	// The upstream genuinely received and reflected the real key...
	if !strings.Contains(body, "Authorization") {
		t.Fatalf("echo did not reflect headers: %s", body)
	}
	// ...but it must not survive in what the agent sees.
	assertNoKey(t, "echo response body", body)
}

// AC3: a request outside policy is denied at the broker and never reaches upstream.
func TestAPI_PolicyDeny(t *testing.T) {
	var hits int32
	fx, token := setup(t, policy.Policy{AllowedMethods: []string{"GET"}, AllowedPaths: []string{"/v1/"}}, &hits)

	// /admin is not in the allowlist.
	rec := doRequest(t, fx.handler, "GET", "http://broker/admin/secrets", token)
	if rec.Code == http.StatusOK {
		t.Fatalf("policy-denied request returned 200; body = %s", rec.Body.String())
	}
	if rec.Code < 400 {
		t.Fatalf("expected a 4xx denial, got %d", rec.Code)
	}
	assertNoKey(t, "deny body", rec.Body.String())
	if hits != 0 {
		t.Fatalf("denied request reached upstream %d times, want 0", hits)
	}
	assertAudit(t, fx, audit.Deny)
}

func TestAPI_UnknownProxyDenied(t *testing.T) {
	var hits int32
	fx, _ := setup(t, policy.Policy{AllowedMethods: []string{"GET"}, AllowedPaths: []string{"/verify"}}, &hits)
	rec := doRequest(t, fx.handler, "GET", "http://broker/verify", "bogus-token")
	if rec.Code == http.StatusOK {
		t.Fatal("unknown proxy returned 200")
	}
	assertNoKey(t, "unknown-proxy body", rec.Body.String())
	if hits != 0 {
		t.Fatalf("unknown proxy reached upstream, hits=%d", hits)
	}
}

func TestAPI_MissingAuthDenied(t *testing.T) {
	var hits int32
	fx, _ := setup(t, policy.Policy{AllowedMethods: []string{"GET"}, AllowedPaths: []string{"/verify"}}, &hits)
	rec := doRequest(t, fx.handler, "GET", "http://broker/verify", "")
	if rec.Code == http.StatusOK {
		t.Fatal("missing auth returned 200")
	}
}

// AC9 for the allow path: a successful forward writes an allow audit record.
func TestAPI_Success_WritesAuditAllow(t *testing.T) {
	var hits int32
	fx, token := setup(t, policy.Policy{AllowedMethods: []string{"GET"}, AllowedPaths: []string{"/verify"}}, &hits)
	doRequest(t, fx.handler, "GET", "http://broker/verify", token)
	assertAudit(t, fx, audit.Allow)
}

// Rate limiting: requests beyond the per-minute cap are denied without reaching upstream.
func TestAPI_RateLimited(t *testing.T) {
	var hits int32
	fx, token := setup(t, policy.Policy{AllowedMethods: []string{"GET"}, AllowedPaths: []string{"/verify"}, RateLimitPerMin: 2}, &hits)
	for i := 0; i < 2; i++ {
		if rec := doRequest(t, fx.handler, "GET", "http://broker/verify", token); rec.Code != 200 {
			t.Fatalf("request %d within limit denied: %d", i+1, rec.Code)
		}
	}
	rec := doRequest(t, fx.handler, "GET", "http://broker/verify", token)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("over-limit status = %d, want 429", rec.Code)
	}
	if hits != 2 {
		t.Fatalf("rate-limited request reached upstream; hits=%d", hits)
	}
}

func assertNoKey(t *testing.T, where, s string) {
	t.Helper()
	if strings.Contains(s, realKey) {
		t.Fatalf("real key leaked in %s: %s", where, s)
	}
	if strings.Contains(s, "sk-live") {
		t.Fatalf("key prefix leaked in %s: %s", where, s)
	}
}

func headerDump(h http.Header) string {
	var b strings.Builder
	_ = h.Write(&b)
	return b.String()
}

func assertAudit(t *testing.T, fx *fixture, want audit.Decision) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(fx.auditDir, "audit.log"))
	if err != nil {
		t.Fatalf("read audit: %v", err)
	}
	if !strings.Contains(string(raw), string(want)) {
		t.Fatalf("audit log missing a %q record: %s", want, raw)
	}
	assertNoKey(t, "audit log", string(raw))
}
