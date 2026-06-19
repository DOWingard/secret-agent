package policy

import (
	"sync"
	"testing"
)

func TestEvaluateHTTP_Table(t *testing.T) {
	p := Policy{
		AllowedMethods: []string{"GET", "POST"},
		AllowedPaths:   []string{"/v1/", "/health"},
	}
	cases := []struct {
		name   string
		req    HTTPRequest
		expect bool
	}{
		{"allowed GET under prefix", HTTPRequest{"GET", "/v1/things"}, true},
		{"allowed POST exact health", HTTPRequest{"POST", "/health"}, true},
		{"method not allowed", HTTPRequest{"DELETE", "/v1/things"}, false},
		{"path not allowed", HTTPRequest{"GET", "/admin/secrets"}, false},
		{"prefix must match at start", HTTPRequest{"GET", "/x/v1/things"}, false},
		{"method case-insensitive", HTTPRequest{"get", "/v1/things"}, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			d := p.EvaluateHTTP(c.req)
			if d.Allow != c.expect {
				t.Fatalf("EvaluateHTTP(%+v).Allow = %v, want %v (reason=%q)", c.req, d.Allow, c.expect, d.Reason)
			}
			if !d.Allow && d.Reason == "" {
				t.Error("deny decision must carry a reason")
			}
		})
	}
}

// Fail-closed: an empty method or path allowlist denies everything.
func TestEvaluateHTTP_EmptyAllowlistDenies(t *testing.T) {
	for _, p := range []Policy{
		{},
		{AllowedMethods: []string{"GET"}}, // no paths
		{AllowedPaths: []string{"/v1/"}},  // no methods
	} {
		if d := p.EvaluateHTTP(HTTPRequest{"GET", "/v1/x"}); d.Allow {
			t.Fatalf("empty-allowlist policy %+v allowed a request", p)
		}
	}
}

func TestEvaluateSSH_Table(t *testing.T) {
	p := Policy{
		AllowedHosts:      []string{"web1", "web2"},
		AllowedPrincipals: []string{"deploy"},
	}
	cases := []struct {
		name   string
		req    SSHRequest
		expect bool
	}{
		{"allowed host+principal", SSHRequest{"web1", "deploy", "uptime"}, true},
		{"host not allowed", SSHRequest{"db1", "deploy", "uptime"}, false},
		{"principal not allowed", SSHRequest{"web1", "root", "uptime"}, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if d := p.EvaluateSSH(c.req); d.Allow != c.expect {
				t.Fatalf("EvaluateSSH(%+v).Allow = %v, want %v", c.req, d.Allow, c.expect)
			}
		})
	}
}

// Fail-closed: empty host or principal allowlist denies.
func TestEvaluateSSH_EmptyAllowlistDenies(t *testing.T) {
	for _, p := range []Policy{
		{},
		{AllowedHosts: []string{"web1"}},        // no principals
		{AllowedPrincipals: []string{"deploy"}}, // no hosts
	} {
		if d := p.EvaluateSSH(SSHRequest{"web1", "deploy", "x"}); d.Allow {
			t.Fatalf("empty-allowlist SSH policy %+v allowed a request", p)
		}
	}
}

// ForcedCommand: only the exact command is permitted when set.
func TestEvaluateSSH_ForcedCommand(t *testing.T) {
	p := Policy{
		AllowedHosts:      []string{"web1"},
		AllowedPrincipals: []string{"deploy"},
		ForcedCommand:     "uptime",
	}
	if d := p.EvaluateSSH(SSHRequest{"web1", "deploy", "uptime"}); !d.Allow {
		t.Fatalf("forced command exact match denied: %q", d.Reason)
	}
	if d := p.EvaluateSSH(SSHRequest{"web1", "deploy", "rm -rf /"}); d.Allow {
		t.Fatal("forced command allowed a different command")
	}
	// Even an empty requested command is denied when a forced command is set.
	if d := p.EvaluateSSH(SSHRequest{"web1", "deploy", ""}); d.Allow {
		t.Fatal("forced command allowed an empty command")
	}
}

func TestLimiter_Boundary(t *testing.T) {
	l := NewLimiter()
	const perMin = 3
	for i := 0; i < perMin; i++ {
		if !l.Allow("proxy-A", perMin) {
			t.Fatalf("request %d within limit was denied", i+1)
		}
	}
	if l.Allow("proxy-A", perMin) {
		t.Fatal("request over the limit was allowed")
	}
	// A different proxy has an independent bucket.
	if !l.Allow("proxy-B", perMin) {
		t.Fatal("independent proxy bucket was denied")
	}
}

// perMin == 0 means unlimited.
func TestLimiter_Unlimited(t *testing.T) {
	l := NewLimiter()
	for i := 0; i < 1000; i++ {
		if !l.Allow("p", 0) {
			t.Fatalf("unlimited limiter denied at request %d", i+1)
		}
	}
}

func TestLimiter_ConcurrentSafe(t *testing.T) {
	l := NewLimiter()
	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			l.Allow("shared", 10)
		}()
	}
	wg.Wait() // race detector asserts no data race on the shared bucket
}
