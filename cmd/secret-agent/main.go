// Command secret-agent is the single binary for the broker and its clients. The
// serve subcommand runs the broker; ssh is the agent-side mediated client; all
// other subcommands are thin HTTP clients to the developer admin socket. A
// caller's capabilities are bounded by which token and socket it can reach.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"

	"github.com/derekwingard/secret-agent/internal/broker"
	"github.com/derekwingard/secret-agent/internal/config"
	"github.com/derekwingard/secret-agent/internal/sshmed"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	cmd := os.Args[1]
	args := os.Args[2:]

	var err error
	switch cmd {
	case "serve":
		err = cmdServe()
	case "register-agent":
		err = cmdRegisterAgent(args)
	case "provision-api":
		err = cmdProvisionAPI(args)
	case "provision-ssh":
		err = cmdProvisionSSH(args)
	case "issue":
		err = cmdIssue(args)
	case "revoke":
		err = cmdRevoke(args)
	case "rotate":
		err = cmdRotate(args)
	case "set-host":
		err = cmdSetHost(args)
	case "audit":
		err = cmdAudit(args)
	case "ssh":
		os.Exit(cmdSSH(args))
	case "-h", "--help", "help":
		usage()
		return
	default:
		fmt.Fprintf(os.Stderr, "unknown subcommand %q\n", cmd)
		usage()
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprint(os.Stderr, `secret-agent — secretless credential broker

Usage:
  secret-agent serve                         run the broker (reads env config)
  secret-agent register-agent                register an agent, print its token
  secret-agent provision-api --value K --target-base URL [--header-name H] [--header-tmpl T]
  secret-agent provision-ssh --value PEM --ssh-user U   (--value @file to read a key file)
  secret-agent issue --agent ID --secret ID --type api_key|ssh_key [policy flags] [--ttl SECS]
  secret-agent revoke --id PROXY_ID
  secret-agent rotate --secret ID --value K            (--value @file supported)
  secret-agent set-host --name web1 --addr 10.0.0.5:22
  secret-agent audit
  secret-agent ssh HOST COMMAND...                     (agent client; needs agent+proxy tokens)

Admin subcommands talk to the admin socket (SECRET_AGENT_ADMIN_SOCKET) using
SECRET_AGENT_ADMIN_TOKEN. The ssh client uses SECRET_AGENT_SSH_SOCKET with
SECRET_AGENT_AGENT_TOKEN and SECRET_AGENT_PROXY_TOKEN.
`)
}

// --- serve ---

func cmdServe() error {
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	b, err := broker.New(cfg)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	fmt.Fprintf(os.Stderr, "secret-agent: egress=%s ssh=%s admin=%s\n", cfg.EgressAddr, cfg.SSHSocket, cfg.AdminSocket)
	return b.Run(ctx)
}

// --- ssh client ---

func cmdSSH(args []string) int {
	if len(args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: secret-agent ssh HOST COMMAND...")
		return 2
	}
	host := args[0]
	command := strings.Join(args[1:], " ")
	socket := envOr("SECRET_AGENT_SSH_SOCKET", "run/ssh.sock")
	agentTok := os.Getenv("SECRET_AGENT_AGENT_TOKEN")
	proxyTok := os.Getenv("SECRET_AGENT_PROXY_TOKEN")
	if agentTok == "" || proxyTok == "" {
		fmt.Fprintln(os.Stderr, "error: SECRET_AGENT_AGENT_TOKEN and SECRET_AGENT_PROXY_TOKEN are required")
		return 2
	}
	code, err := sshmed.RunClient(socket, agentTok, proxyTok, host, command, os.Stdin, os.Stdout, os.Stderr)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		if code < 0 {
			return 1
		}
	}
	if code < 0 {
		return 1
	}
	return code
}

// --- admin client ---

type adminClient struct {
	socket string
	token  string
	http   *http.Client
}

func newAdminClient() (*adminClient, error) {
	socket := envOr("SECRET_AGENT_ADMIN_SOCKET", "run/admin.sock")
	token := os.Getenv("SECRET_AGENT_ADMIN_TOKEN")
	if token == "" {
		return nil, fmt.Errorf("SECRET_AGENT_ADMIN_TOKEN is required for admin commands")
	}
	return &adminClient{
		socket: socket,
		token:  token,
		http: &http.Client{Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "unix", socket)
			},
		}},
	}, nil
}

func (c *adminClient) do(method, path string, body any) (map[string]any, error) {
	var rdr io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rdr = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, "http://admin"+path, rdr)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("cannot reach admin socket %s: %w", c.socket, err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	out := map[string]any{}
	if len(bytes.TrimSpace(raw)) > 0 {
		_ = json.Unmarshal(raw, &out)
	}
	if resp.StatusCode/100 != 2 {
		if msg, ok := out["error"].(string); ok {
			return out, fmt.Errorf("admin %s %s: %s", method, path, msg)
		}
		return out, fmt.Errorf("admin %s %s: status %d", method, path, resp.StatusCode)
	}
	return out, nil
}

func cmdRegisterAgent(_ []string) error {
	c, err := newAdminClient()
	if err != nil {
		return err
	}
	out, err := c.do("POST", "/agents", map[string]any{})
	if err != nil {
		return err
	}
	return printJSON(out)
}

func cmdProvisionAPI(args []string) error {
	fs := flags(args)
	c, err := newAdminClient()
	if err != nil {
		return err
	}
	val, err := valueOrFile(fs["value"])
	if err != nil {
		return err
	}
	out, err := c.do("POST", "/secrets/api", map[string]any{
		"value":       val,
		"header_name": flagOr(fs, "header-name", "Authorization"),
		"header_tmpl": flagOr(fs, "header-tmpl", "Bearer %s"),
		"target_base": fs["target-base"],
	})
	if err != nil {
		return err
	}
	return printJSON(out)
}

func cmdProvisionSSH(args []string) error {
	fs := flags(args)
	c, err := newAdminClient()
	if err != nil {
		return err
	}
	val, err := valueOrFile(fs["value"])
	if err != nil {
		return err
	}
	out, err := c.do("POST", "/secrets/ssh", map[string]any{
		"value":    val,
		"ssh_user": fs["ssh-user"],
	})
	if err != nil {
		return err
	}
	return printJSON(out)
}

func cmdIssue(args []string) error {
	fs := flags(args)
	c, err := newAdminClient()
	if err != nil {
		return err
	}
	ttl := 3600
	if v, ok := fs["ttl"]; ok {
		if n, err := strconv.Atoi(v); err == nil {
			ttl = n
		}
	}
	rate := 0
	if v, ok := fs["rate"]; ok {
		if n, err := strconv.Atoi(v); err == nil {
			rate = n
		}
	}
	body := map[string]any{
		"agent_id":           fs["agent"],
		"secret_id":          fs["secret"],
		"type":               fs["type"],
		"allowed_methods":    csv(fs["methods"]),
		"allowed_paths":      csv(fs["paths"]),
		"allowed_hosts":      csv(fs["hosts"]),
		"allowed_principals": csv(fs["principals"]),
		"forced_command":     fs["forced-command"],
		"rate_limit_per_min": rate,
		"ttl_seconds":        ttl,
	}
	out, err := c.do("POST", "/proxies", body)
	if err != nil {
		return err
	}
	return printJSON(out)
}

func cmdRevoke(args []string) error {
	fs := flags(args)
	c, err := newAdminClient()
	if err != nil {
		return err
	}
	out, err := c.do("DELETE", "/proxies/"+fs["id"], nil)
	if err != nil {
		return err
	}
	return printJSON(out)
}

func cmdRotate(args []string) error {
	fs := flags(args)
	c, err := newAdminClient()
	if err != nil {
		return err
	}
	val, err := valueOrFile(fs["value"])
	if err != nil {
		return err
	}
	out, err := c.do("POST", "/secrets/"+fs["secret"]+"/rotate", map[string]any{"value": val})
	if err != nil {
		return err
	}
	return printJSON(out)
}

func cmdSetHost(args []string) error {
	fs := flags(args)
	c, err := newAdminClient()
	if err != nil {
		return err
	}
	out, err := c.do("POST", "/hosts", map[string]any{"name": fs["name"], "addr": fs["addr"]})
	if err != nil {
		return err
	}
	return printJSON(out)
}

func cmdAudit(_ []string) error {
	c, err := newAdminClient()
	if err != nil {
		return err
	}
	out, err := c.do("GET", "/audit", nil)
	if err != nil {
		return err
	}
	return printJSON(out)
}

// --- flag and value helpers ---

// flags parses --key value and --key=value pairs into a map. Bare flags map to "true".
func flags(args []string) map[string]string {
	m := map[string]string{}
	for i := 0; i < len(args); i++ {
		a := args[i]
		if !strings.HasPrefix(a, "--") {
			continue
		}
		a = strings.TrimPrefix(a, "--")
		if eq := strings.IndexByte(a, '='); eq >= 0 {
			m[a[:eq]] = a[eq+1:]
			continue
		}
		if i+1 < len(args) && !strings.HasPrefix(args[i+1], "--") {
			m[a] = args[i+1]
			i++
		} else {
			m[a] = "true"
		}
	}
	return m
}

func flagOr(m map[string]string, key, def string) string {
	if v, ok := m[key]; ok && v != "" {
		return v
	}
	return def
}

func csv(s string) []string {
	if s == "" {
		return nil
	}
	parts := strings.Split(s, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// valueOrFile returns v directly, or reads a file when v begins with '@'. This
// keeps a private key off the command line (where it would land in ps/history).
func valueOrFile(v string) (string, error) {
	if strings.HasPrefix(v, "@") {
		b, err := os.ReadFile(v[1:])
		if err != nil {
			return "", err
		}
		return string(b), nil
	}
	return v, nil
}

func envOr(name, def string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return def
}

func printJSON(v any) error {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}
