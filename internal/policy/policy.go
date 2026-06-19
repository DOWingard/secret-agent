// Package policy evaluates whether a requested operation is permitted by a
// per-proxy policy. Every check fails closed: an empty allowlist denies, and an
// unmatched field denies. Policy holds no secret material.
package policy

import (
	"fmt"
	"strings"
)

// Policy is the per-proxy operation allowlist. The API fields constrain HTTP
// requests; the SSH fields constrain SSH sessions. RateLimitPerMin of 0 means
// unlimited.
type Policy struct {
	AllowedMethods    []string // API: e.g. ["GET","POST"]
	AllowedPaths      []string // API: path prefixes, e.g. ["/v1/"]
	AllowedHosts      []string // SSH: e.g. ["web1","web2"]
	AllowedPrincipals []string // SSH: login users allowed
	ForcedCommand     string   // SSH: if non-empty, only this exact command is allowed
	RateLimitPerMin   int      // 0 = unlimited
}

// HTTPRequest is the policy-relevant view of an egress HTTP request.
type HTTPRequest struct{ Method, Path string }

// SSHRequest is the policy-relevant view of a mediated SSH operation.
type SSHRequest struct{ Host, Principal, Command string }

// Decision is the outcome of a policy evaluation. A deny always carries a
// human-readable Reason (which never contains secret material).
type Decision struct {
	Allow  bool
	Reason string
}

func allow() Decision                   { return Decision{Allow: true} }
func deny(f string) Decision            { return Decision{Allow: false, Reason: f} }
func denyf(f string, a ...any) Decision { return deny(fmt.Sprintf(f, a...)) }

// EvaluateHTTP permits the request only if its method is in AllowedMethods
// (case-insensitive) and its path begins with one of AllowedPaths. An empty
// allowlist on either dimension denies.
func (p Policy) EvaluateHTTP(r HTTPRequest) Decision {
	if !containsFold(p.AllowedMethods, r.Method) {
		return denyf("method %s not allowed", r.Method)
	}
	if !hasAllowedPrefix(p.AllowedPaths, r.Path) {
		return denyf("path %s not allowed", r.Path)
	}
	return allow()
}

// EvaluateSSH permits the operation only if its host and principal are in their
// allowlists and, when ForcedCommand is set, the command matches it exactly. An
// empty host or principal allowlist denies.
func (p Policy) EvaluateSSH(r SSHRequest) Decision {
	if !contains(p.AllowedHosts, r.Host) {
		return denyf("host %s not allowed", r.Host)
	}
	if !contains(p.AllowedPrincipals, r.Principal) {
		return denyf("principal %s not allowed", r.Principal)
	}
	if p.ForcedCommand != "" && r.Command != p.ForcedCommand {
		return deny("command does not match the forced command")
	}
	return allow()
}

func contains(set []string, v string) bool {
	for _, s := range set {
		if s == v {
			return true
		}
	}
	return false
}

func containsFold(set []string, v string) bool {
	for _, s := range set {
		if strings.EqualFold(s, v) {
			return true
		}
	}
	return false
}

func hasAllowedPrefix(prefixes []string, path string) bool {
	for _, pre := range prefixes {
		if pre != "" && strings.HasPrefix(path, pre) {
			return true
		}
	}
	return false
}
