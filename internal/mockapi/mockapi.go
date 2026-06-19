// Package mockapi is the single definition of the demonstration upstream API,
// shared by the automated tests and the runnable cmd/mock-upstream binary so the
// two can never drift. It authenticates a request only when it bears the real
// key, and proves receipt with a fingerprint (a hash prefix) rather than ever
// echoing the key back.
package mockapi

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
)

// Config carries the one real key this mock accepts and how it is presented on
// the wire.
type Config struct {
	RealKey    string // the real credential the broker should inject
	HeaderName string // e.g. "Authorization"
	HeaderTmpl string // e.g. "Bearer %s"
}

// Fingerprint is the first 12 hex chars of the SHA-256 of the key. It proves the
// correct key arrived without disclosing it.
func Fingerprint(key string) string {
	sum := sha256.Sum256([]byte(key))
	return hex.EncodeToString(sum[:])[:12]
}

// Handler returns the mock API. Routes:
//
//	GET /verify : 200 {"authenticated":true,"key_fp":"<fp>"} iff the request bears
//	             the real key; otherwise 401 {"authenticated":false}.
//	ANY /echo   : reflects all received request headers in the body, used to prove
//	             the broker redacts the real key even when the upstream echoes it.
//
// It never returns the real key in any response.
func Handler(cfg Config) http.Handler {
	mux := http.NewServeMux()
	expected := fmt.Sprintf(cfg.HeaderTmpl, cfg.RealKey)

	mux.HandleFunc("/verify", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Header.Get(cfg.HeaderName) == expected {
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"authenticated": true,
				"key_fp":        Fingerprint(cfg.RealKey),
			})
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
		_ = json.NewEncoder(w).Encode(map[string]any{"authenticated": false})
	})

	// /echo reflects the received headers verbatim. This deliberately includes
	// the injected credential header so a missing redaction pass in the broker
	// would surface the real key to the agent — and be caught by tests.
	mux.HandleFunc("/echo", func(w http.ResponseWriter, r *http.Request) {
		headers := map[string]string{}
		for k, v := range r.Header {
			if len(v) > 0 {
				headers[k] = v[0]
			}
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]any{"received_headers": headers})
	})

	return mux
}
