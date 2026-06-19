package broker

import (
	"bufio"
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/derekwingard/secret-agent/internal/audit"
	"github.com/derekwingard/secret-agent/internal/crypto"
	"github.com/derekwingard/secret-agent/internal/policy"
	"github.com/derekwingard/secret-agent/internal/proxy"
	"github.com/derekwingard/secret-agent/internal/store"
)

// newAdminMux builds the developer-facing admin API. Every route is guarded by
// the admin token via a constant-time comparison. The agent cannot reach these
// routes: it lacks the admin token and the 0600 admin socket.
func (b *Broker) newAdminMux() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /agents", b.guard(b.handleRegisterAgent))
	mux.HandleFunc("POST /secrets/api", b.guard(b.handleProvisionAPI))
	mux.HandleFunc("POST /secrets/ssh", b.guard(b.handleProvisionSSH))
	mux.HandleFunc("POST /proxies", b.guard(b.handleIssueProxy))
	mux.HandleFunc("DELETE /proxies/{id}", b.guard(b.handleRevoke))
	mux.HandleFunc("POST /secrets/{id}/rotate", b.guard(b.handleRotate))
	mux.HandleFunc("POST /hosts", b.guard(b.handleSetHost))
	mux.HandleFunc("GET /audit", b.guard(b.handleAudit))
	return mux
}

// guard enforces the admin token before invoking h.
func (b *Broker) guard(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tok := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		if !crypto.ConstantTimeEqualHex(crypto.HashToken(tok), crypto.HashToken(b.cfg.AdminToken)) {
			writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "admin authentication failed"})
			return
		}
		h(w, r)
	}
}

func (b *Broker) handleRegisterAgent(w http.ResponseWriter, r *http.Request) {
	token, err := crypto.RandomToken(32)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, errBody(err))
		return
	}
	id, err := crypto.RandomToken(8)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, errBody(err))
		return
	}
	agentID := "agent-" + id
	werr := b.store.Write(func(db *store.DB) error {
		db.Agents[agentID] = store.Agent{ID: agentID, TokenHash: crypto.HashToken(token)}
		return nil
	})
	if werr != nil {
		writeJSON(w, http.StatusInternalServerError, errBody(werr))
		return
	}
	// The token is returned exactly once; only its hash is persisted.
	writeJSON(w, http.StatusOK, map[string]any{"id": agentID, "token": token})
}

type apiSecretReq struct {
	Value      string `json:"value"`
	HeaderName string `json:"header_name"`
	HeaderTmpl string `json:"header_tmpl"`
	TargetBase string `json:"target_base"`
}

func (b *Broker) handleProvisionAPI(w http.ResponseWriter, r *http.Request) {
	var req apiSecretReq
	if !decode(w, r, &req) {
		return
	}
	if req.Value == "" || req.TargetBase == "" || req.HeaderName == "" || req.HeaderTmpl == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "missing required field"})
		return
	}
	id, err := newSecretID()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, errBody(err))
		return
	}
	werr := b.store.Write(func(db *store.DB) error {
		db.Secrets[id] = store.Secret{
			ID: id, Type: store.SecretAPIKey, Value: []byte(req.Value),
			HeaderName: req.HeaderName, HeaderTmpl: req.HeaderTmpl,
			TargetBase: req.TargetBase, UpdatedAt: time.Now(),
		}
		return nil
	})
	if werr != nil {
		writeJSON(w, http.StatusInternalServerError, errBody(werr))
		return
	}
	// The response never echoes the secret value.
	writeJSON(w, http.StatusOK, map[string]any{"id": id, "type": "api_key"})
}

type sshSecretReq struct {
	Value   string `json:"value"`
	SSHUser string `json:"ssh_user"`
}

func (b *Broker) handleProvisionSSH(w http.ResponseWriter, r *http.Request) {
	var req sshSecretReq
	if !decode(w, r, &req) {
		return
	}
	if req.Value == "" || req.SSHUser == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "missing required field"})
		return
	}
	id, err := newSecretID()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, errBody(err))
		return
	}
	werr := b.store.Write(func(db *store.DB) error {
		db.Secrets[id] = store.Secret{
			ID: id, Type: store.SecretSSHKey, Value: []byte(req.Value),
			SSHUser: req.SSHUser, UpdatedAt: time.Now(),
		}
		return nil
	})
	if werr != nil {
		writeJSON(w, http.StatusInternalServerError, errBody(werr))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"id": id, "type": "ssh_key"})
}

type issueReq struct {
	AgentID           string   `json:"agent_id"`
	SecretID          string   `json:"secret_id"`
	Type              string   `json:"type"`
	AllowedMethods    []string `json:"allowed_methods"`
	AllowedPaths      []string `json:"allowed_paths"`
	AllowedHosts      []string `json:"allowed_hosts"`
	AllowedPrincipals []string `json:"allowed_principals"`
	ForcedCommand     string   `json:"forced_command"`
	RateLimitPerMin   int      `json:"rate_limit_per_min"`
	TTLSeconds        int      `json:"ttl_seconds"`
}

func (b *Broker) handleIssueProxy(w http.ResponseWriter, r *http.Request) {
	var req issueReq
	if !decode(w, r, &req) {
		return
	}
	pol := policy.Policy{
		AllowedMethods:    req.AllowedMethods,
		AllowedPaths:      req.AllowedPaths,
		AllowedHosts:      req.AllowedHosts,
		AllowedPrincipals: req.AllowedPrincipals,
		ForcedCommand:     req.ForcedCommand,
		RateLimitPerMin:   req.RateLimitPerMin,
	}
	ttl := time.Duration(req.TTLSeconds) * time.Second
	token, id, err := proxy.Issue(b.store, proxy.IssueParams{
		AgentID: req.AgentID, SecretID: req.SecretID,
		Type: store.SecretType(req.Type), Policy: pol, TTL: ttl,
	})
	if err != nil {
		writeJSON(w, http.StatusBadRequest, errBody(err))
		return
	}
	// The proxy token is returned once; only its hash is persisted.
	writeJSON(w, http.StatusOK, map[string]any{"id": id, "token": token})
}

func (b *Broker) handleRevoke(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := proxy.Revoke(b.store, id); err != nil {
		writeJSON(w, http.StatusNotFound, errBody(err))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"revoked": id})
}

type rotateReq struct {
	Value string `json:"value"`
}

func (b *Broker) handleRotate(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var req rotateReq
	if !decode(w, r, &req) {
		return
	}
	if req.Value == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "missing value"})
		return
	}
	if err := proxy.RotateSecret(b.store, id, []byte(req.Value)); err != nil {
		writeJSON(w, http.StatusNotFound, errBody(err))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"rotated": id})
}

type setHostReq struct {
	Name string `json:"name"`
	Addr string `json:"addr"`
}

// handleSetHost binds a logical SSH host name to a dial address. This is a
// deployment concern: the agent and policy use the logical name while the broker
// dials (and pins) the address.
func (b *Broker) handleSetHost(w http.ResponseWriter, r *http.Request) {
	var req setHostReq
	if !decode(w, r, &req) {
		return
	}
	if req.Name == "" || req.Addr == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "missing name or addr"})
		return
	}
	b.sshServer.SetHost(req.Name, req.Addr)
	writeJSON(w, http.StatusOK, map[string]any{"name": req.Name, "addr": req.Addr})
}

func (b *Broker) handleAudit(w http.ResponseWriter, r *http.Request) {
	records, err := tailAudit(b.cfg.AuditPath, 200)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, errBody(err))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"records": records})
}

// tailAudit reads up to n most-recent records from the JSONL audit file.
func tailAudit(path string, n int) ([]audit.Record, error) {
	f, err := os.Open(path)
	if os.IsNotExist(err) {
		return []audit.Record{}, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var all []audit.Record
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1024*1024), 1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var rec audit.Record
		if err := json.Unmarshal([]byte(line), &rec); err == nil {
			all = append(all, rec)
		}
	}
	if len(all) > n {
		all = all[len(all)-n:]
	}
	return all, nil
}

// --- small helpers ---

func newSecretID() (string, error) {
	id, err := crypto.RandomToken(8)
	if err != nil {
		return "", err
	}
	return "sec-" + id, nil
}

func decode(w http.ResponseWriter, r *http.Request, v any) bool {
	if err := json.NewDecoder(r.Body).Decode(v); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid JSON body"})
		return false
	}
	return true
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func errBody(err error) map[string]any {
	return map[string]any{"error": err.Error()}
}
