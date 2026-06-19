// Package broker is the composition root. It opens the encrypted store and audit
// log, builds the egress and SSH-mediation handlers, and runs the three
// single-purpose listeners: a loopback TCP egress port (agent-facing), a unix
// SSH-control socket (agent-facing), and a 0600 unix admin socket
// (developer-facing). Capabilities are separated by which listener and token a
// caller can reach.
package broker

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"time"

	"github.com/derekwingard/secret-agent/internal/audit"
	"github.com/derekwingard/secret-agent/internal/config"
	"github.com/derekwingard/secret-agent/internal/egress"
	"github.com/derekwingard/secret-agent/internal/policy"
	"github.com/derekwingard/secret-agent/internal/sshmed"
	"github.com/derekwingard/secret-agent/internal/store"
)

// Broker holds the running broker's shared state and the three handlers.
type Broker struct {
	cfg       *config.Config
	store     *store.Store
	audit     *audit.Logger
	egress    *egress.Handler
	sshServer *sshmed.Server
	adminMux  http.Handler
}

// New opens the store and audit log and assembles the handlers. It does not
// listen until Run is called.
func New(cfg *config.Config) (*Broker, error) {
	st, err := store.Open(cfg.StorePath, cfg.MasterKey)
	if err != nil {
		return nil, fmt.Errorf("broker: open store: %w", err)
	}
	lg, err := audit.Open(cfg.AuditPath)
	if err != nil {
		return nil, fmt.Errorf("broker: open audit: %w", err)
	}
	limiter := policy.NewLimiter()

	b := &Broker{
		cfg:       cfg,
		store:     st,
		audit:     lg,
		egress:    egress.New(st, lg, limiter),
		sshServer: sshmed.NewServer(st, lg, limiter, cfg.KnownHosts),
	}
	b.adminMux = b.newAdminMux()
	return b, nil
}

// SSHServer exposes the SSH-mediation server so logical host->address bindings
// can be registered (a deployment concern).
func (b *Broker) SSHServer() *sshmed.Server { return b.sshServer }

// Run starts all three listeners and blocks until ctx is cancelled, then stops
// them. Each listener serves a distinct trust relationship.
func (b *Broker) Run(ctx context.Context) error {
	// Egress: loopback TCP, agent-facing.
	egressLn, err := net.Listen("tcp", b.cfg.EgressAddr)
	if err != nil {
		return fmt.Errorf("broker: listen egress %s: %w", b.cfg.EgressAddr, err)
	}
	egressSrv := &http.Server{Handler: b.egress}

	// SSH control: unix socket, agent-facing.
	sshLn, err := listenUnix(b.cfg.SSHSocket, 0o600)
	if err != nil {
		egressLn.Close()
		return fmt.Errorf("broker: listen ssh socket: %w", err)
	}

	// Admin: unix socket, mode 0600, developer-facing.
	adminLn, err := listenUnix(b.cfg.AdminSocket, 0o600)
	if err != nil {
		egressLn.Close()
		sshLn.Close()
		return fmt.Errorf("broker: listen admin socket: %w", err)
	}
	adminSrv := &http.Server{Handler: b.adminMux}

	errCh := make(chan error, 3)
	go func() { errCh <- serveHTTP(egressSrv, egressLn) }()
	go func() { errCh <- b.sshServer.Serve(sshLn) }()
	go func() { errCh <- serveHTTP(adminSrv, adminLn) }()

	select {
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = egressSrv.Shutdown(shutdownCtx)
		_ = adminSrv.Shutdown(shutdownCtx)
		sshLn.Close()
		return nil
	case err := <-errCh:
		// One listener failed; tear the others down.
		egressLn.Close()
		sshLn.Close()
		adminLn.Close()
		return err
	}
}

func serveHTTP(s *http.Server, ln net.Listener) error {
	err := s.Serve(ln)
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

// listenUnix creates a unix socket with the given mode, removing any stale
// socket file first.
func listenUnix(path string, mode os.FileMode) (net.Listener, error) {
	if err := os.MkdirAll(dir(path), 0o700); err != nil {
		return nil, err
	}
	// Remove a stale socket so bind does not fail with "address in use".
	if fi, err := os.Stat(path); err == nil && fi.Mode()&os.ModeSocket != 0 {
		_ = os.Remove(path)
	}
	ln, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, mode); err != nil {
		ln.Close()
		return nil, err
	}
	return ln, nil
}

func dir(path string) string {
	for i := len(path) - 1; i >= 0; i-- {
		if path[i] == '/' {
			if i == 0 {
				return "/"
			}
			return path[:i]
		}
	}
	return "."
}
