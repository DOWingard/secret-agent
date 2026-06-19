package sshmed

import (
	"fmt"
	"io"
	"net"
	"sync"
	"time"

	"github.com/derekwingard/secret-agent/internal/audit"
	"github.com/derekwingard/secret-agent/internal/crypto"
	"github.com/derekwingard/secret-agent/internal/policy"
	"github.com/derekwingard/secret-agent/internal/proxy"
	"github.com/derekwingard/secret-agent/internal/store"
)

// Server is the broker-side SSH control listener. The agent connects over a unix
// socket, authenticates with its agent token, and names a logical host and
// command; the broker resolves the proxy, enforces policy, dials the resolved
// address with the held key, and streams stdio. The broker is the SSH client;
// the agent never receives key material.
type Server struct {
	store      *store.Store
	audit      *audit.Logger
	limiter    *policy.Limiter
	knownHosts string
	mu         sync.RWMutex
	hosts      map[string]string // logical host name -> dial address
}

// NewServer builds an SSH-mediation server. knownHosts is the path to the pinned
// host-key file. Logical host names are mapped to dial addresses via SetHost.
func NewServer(s *store.Store, a *audit.Logger, l *policy.Limiter, knownHosts string) *Server {
	return &Server{
		store:      s,
		audit:      a,
		limiter:    l,
		knownHosts: knownHosts,
		hosts:      make(map[string]string),
	}
}

// SetHost registers the dial address for a logical host name. The agent and
// policy refer to the logical name; the broker dials (and pins) the address.
func (s *Server) SetHost(name, addr string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.hosts[name] = addr
}

// dialTargetFor returns the address to dial (and pin) for a logical host name.
// With no explicit mapping, the logical name is used directly.
func (s *Server) dialTargetFor(name string) string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if a, ok := s.hosts[name]; ok {
		return a
	}
	return name
}

// Serve accepts connections on ln until it is closed.
func (s *Server) Serve(ln net.Listener) error {
	for {
		conn, err := ln.Accept()
		if err != nil {
			return err
		}
		go s.handleConn(conn)
	}
}

func (s *Server) handleConn(conn net.Conn) {
	defer conn.Close()

	typ, payload, err := readFrame(conn)
	if err != nil || typ != frameHandshake {
		return
	}
	var hs handshake
	if err := unmarshalJSON(payload, &hs); err != nil {
		_ = writeJSONFrame(conn, frameDecision, decision{Allowed: false, Reason: "bad handshake"})
		return
	}

	px, sec, allowed, reason, agentID := s.authorize(hs)
	if !allowed {
		s.recordSSH(agentID, proxyID(px), hs, audit.Deny, reason)
		_ = writeJSONFrame(conn, frameDecision, decision{Allowed: false, Reason: reason})
		return
	}

	if err := writeJSONFrame(conn, frameDecision, decision{Allowed: true}); err != nil {
		return
	}

	// Pipe agent stdin frames into the SSH session; pipe SSH stdout/stderr back
	// out as typed frames; finish with an exit frame.
	stdinR, stdinW := io.Pipe()
	go s.pumpStdin(conn, stdinW)

	stdout := &frameWriter{conn: conn, typ: frameStdout}
	stderr := &frameWriter{conn: conn, typ: frameStderr}

	code, runErr := dialAndRun(sec, s.dialTargetFor(hs.Host), hs.Command, s.knownHosts, stdinR, stdout, stderr)
	stdinR.Close()

	res := exitResult{Code: code}
	dec := audit.Allow
	if runErr != nil {
		res.Err = runErr.Error() // sshmed errors carry no secret material
		dec = audit.Deny
	}
	_ = writeJSONFrame(conn, frameExit, res)
	s.recordSSH(agentID, px.ID, hs, dec, sshReason(code, runErr))
}

// authorize validates the agent token, resolves the proxy, and evaluates SSH
// policy. It returns the resolved proxy/secret on success.
func (s *Server) authorize(hs handshake) (px store.Proxy, sec store.Secret, allowed bool, reason, agentID string) {
	px, sec, err := proxy.Resolve(s.store, hs.ProxyToken)
	if err != nil {
		return store.Proxy{}, store.Secret{}, false, "unresolved proxy token", ""
	}
	agentID = px.AgentID

	// The agent token must match the registered agent that owns the proxy.
	var agentHash string
	_ = s.store.Read(func(db *store.DB) error {
		agentHash = db.Agents[px.AgentID].TokenHash
		return nil
	})
	if agentHash == "" || !crypto.ConstantTimeEqualHex(agentHash, crypto.HashToken(hs.AgentToken)) {
		return store.Proxy{}, store.Secret{}, false, "agent authentication failed", agentID
	}

	if sec.Type != store.SecretSSHKey || px.Type != store.SecretSSHKey {
		return store.Proxy{}, store.Secret{}, false, "proxy is not an SSH proxy", agentID
	}

	if !s.limiter.Allow(px.ID, px.Policy.RateLimitPerMin) {
		return store.Proxy{}, store.Secret{}, false, "rate limit exceeded", agentID
	}

	d := px.Policy.EvaluateSSH(policy.SSHRequest{
		Host: hs.Host, Principal: sec.SSHUser, Command: hs.Command,
	})
	if !d.Allow {
		return store.Proxy{}, store.Secret{}, false, d.Reason, agentID
	}
	return px, sec, true, "", agentID
}

func (s *Server) pumpStdin(conn net.Conn, w *io.PipeWriter) {
	for {
		typ, payload, err := readFrame(conn)
		if err != nil {
			w.CloseWithError(err)
			return
		}
		switch typ {
		case frameStdin:
			if _, err := w.Write(payload); err != nil {
				return
			}
		case frameStdinClose:
			w.Close()
			return
		default:
			// Ignore unexpected frames during the data phase.
		}
	}
}

func (s *Server) recordSSH(agentID, proxyID string, hs handshake, d audit.Decision, reason string) {
	_ = s.audit.Record(audit.Record{
		Time: time.Now().UTC(), AgentID: agentID, ProxyID: proxyID,
		Kind: "ssh", Target: hs.Host, Operation: hs.Command,
		Decision: d, Reason: reason,
	})
}

// frameWriter adapts an io.Writer to emit typed data frames on the connection.
type frameWriter struct {
	conn net.Conn
	typ  byte
}

func (fw *frameWriter) Write(p []byte) (int, error) {
	if err := writeFrame(fw.conn, fw.typ, p); err != nil {
		return 0, err
	}
	return len(p), nil
}

func proxyID(px store.Proxy) string { return px.ID }

func sshReason(code int, err error) string {
	if err != nil {
		return err.Error()
	}
	return fmt.Sprintf("exit %d", code)
}
