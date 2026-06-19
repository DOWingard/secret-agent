// Package egress is the API-key adapter. An agent points its HTTP client base
// URL at this handler and presents a proxy token in the Authorization header.
// The handler resolves the proxy, enforces policy and rate limits, injects the
// real key onto the outbound request to the bound upstream, forwards over the
// upstream's own scheme (HTTPS in production), then redacts any occurrence of
// the real key from the response before returning it to the agent.
package egress

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/derekwingard/secret-agent/internal/audit"
	"github.com/derekwingard/secret-agent/internal/policy"
	"github.com/derekwingard/secret-agent/internal/proxy"
	"github.com/derekwingard/secret-agent/internal/store"
)

// maxResponseBytes caps the upstream response so the whole body can be buffered
// and scanned for the real key before anything is returned to the agent.
const maxResponseBytes = 10 << 20 // 10 MiB

// redactionMask replaces any leaked real-key bytes in the response.
const redactionMask = "[REDACTED]"

// hopByHopHeaders are never copied between legs.
var hopByHopHeaders = map[string]bool{
	"Connection": true, "Keep-Alive": true, "Proxy-Authenticate": true,
	"Proxy-Authorization": true, "Te": true, "Trailer": true,
	"Transfer-Encoding": true, "Upgrade": true,
}

// Handler is the egress HTTP handler.
type Handler struct {
	store   *store.Store
	audit   *audit.Logger
	client  *http.Client
	limiter *policy.Limiter
}

// New builds an egress handler over the given store, audit log, and limiter.
func New(s *store.Store, a *audit.Logger, l *policy.Limiter) *Handler {
	return &Handler{
		store:   s,
		audit:   a,
		limiter: l,
		client: &http.Client{
			Timeout: 30 * time.Second,
			// Never follow redirects automatically: a redirect could send the
			// injected credential to an unintended host. Return the 3xx as-is.
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	token := bearerToken(r)

	px, sec, err := proxy.Resolve(h.store, token)
	if err != nil {
		// No proxy id is known on an unresolved token; record what we can.
		h.deny(w, "", "", r, "unresolved proxy token", http.StatusUnauthorized)
		return
	}

	preq := policy.HTTPRequest{Method: r.Method, Path: r.URL.Path}
	if d := px.Policy.EvaluateHTTP(preq); !d.Allow {
		h.deny(w, px.AgentID, px.ID, r, d.Reason, http.StatusForbidden)
		return
	}

	if !h.limiter.Allow(px.ID, px.Policy.RateLimitPerMin) {
		h.deny(w, px.AgentID, px.ID, r, "rate limit exceeded", http.StatusTooManyRequests)
		return
	}

	out, err := h.buildOutbound(r, sec)
	if err != nil {
		h.deny(w, px.AgentID, px.ID, r, "bad outbound request", http.StatusBadGateway)
		return
	}

	resp, err := h.client.Do(out)
	if err != nil {
		// Never %v the error to the client: it could include the URL with creds.
		h.deny(w, px.AgentID, px.ID, r, "upstream request failed", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	if err != nil {
		h.deny(w, px.AgentID, px.ID, r, "reading upstream response failed", http.StatusBadGateway)
		return
	}

	// Redact every occurrence of the real key from headers and body before the
	// agent can observe any of it.
	keyBytes := []byte(sec.Value)
	safeBody := redact(body, keyBytes)
	copySafeHeaders(w.Header(), resp.Header, keyBytes)

	w.WriteHeader(resp.StatusCode)
	_, _ = w.Write(safeBody)

	_ = h.audit.Record(audit.Record{
		Time: time.Now().UTC(), AgentID: px.AgentID, ProxyID: px.ID,
		Kind: "api", Target: r.URL.Path, Operation: r.Method,
		Decision: audit.Allow, Reason: fmt.Sprintf("forwarded %d", resp.StatusCode),
	})
}

// buildOutbound constructs the upstream request: TargetBase + path (+ query),
// the original method and body, the original headers minus the proxy
// Authorization, plus the injected real credential.
func (h *Handler) buildOutbound(r *http.Request, sec store.Secret) (*http.Request, error) {
	target := strings.TrimRight(sec.TargetBase, "/") + r.URL.Path
	if r.URL.RawQuery != "" {
		target += "?" + r.URL.RawQuery
	}
	out, err := http.NewRequestWithContext(r.Context(), r.Method, target, r.Body)
	if err != nil {
		return nil, err
	}
	// Copy non-hop-by-hop headers, but drop the agent's Authorization: it carries
	// the proxy token and must not reach the upstream.
	for k, vs := range r.Header {
		if hopByHopHeaders[http.CanonicalHeaderKey(k)] {
			continue
		}
		if http.CanonicalHeaderKey(k) == "Authorization" {
			continue
		}
		for _, v := range vs {
			out.Header.Add(k, v)
		}
	}
	// Inject the real credential into the configured header.
	out.Header.Set(sec.HeaderName, fmt.Sprintf(sec.HeaderTmpl, string(sec.Value)))
	return out, nil
}

// deny writes a sanitized non-2xx response (no secret in the body) and records a
// deny audit entry.
func (h *Handler) deny(w http.ResponseWriter, agentID, proxyID string, r *http.Request, reason string, status int) {
	_ = h.audit.Record(audit.Record{
		Time: time.Now().UTC(), AgentID: agentID, ProxyID: proxyID,
		Kind: "api", Target: r.URL.Path, Operation: r.Method,
		Decision: audit.Deny, Reason: reason,
	})
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = fmt.Fprintf(w, `{"error":%q}`, reason)
}

func bearerToken(r *http.Request) string {
	h := r.Header.Get("Authorization")
	const p = "Bearer "
	if strings.HasPrefix(h, p) {
		return strings.TrimPrefix(h, p)
	}
	return ""
}

// redact replaces every occurrence of key in data. A zero-length key is a no-op.
func redact(data, key []byte) []byte {
	if len(key) == 0 {
		return data
	}
	return bytes.ReplaceAll(data, key, []byte(redactionMask))
}

// copySafeHeaders copies non-hop-by-hop response headers, redacting any whose
// value contains the real key.
func copySafeHeaders(dst, src http.Header, key []byte) {
	for k, vs := range src {
		if hopByHopHeaders[http.CanonicalHeaderKey(k)] {
			continue
		}
		for _, v := range vs {
			dst.Add(k, string(redact([]byte(v), key)))
		}
	}
}
