# secret-agent

A local, single-host **secretless credential broker**. It lets an autonomous
agent *use* real credentials without the plaintext ever entering the agent's
process, environment, filesystem, logs, or anything that could reach a model
context. The agent holds only a **proxy token**; a separate broker process
redeems it at a trust boundary the agent cannot cross, and never returns the
underlying key.

Two credential types are supported, covering the two fundamental ways to use a
secret without exposing it:

- **HTTP API keys — injected at network egress.** The agent points its HTTP
  client at the broker and sends a proxy token in the normal `Authorization`
  header. The broker swaps in the real key on the outbound request, forwards it,
  and redacts the real key from the response.
- **SSH keys — used behind the boundary.** The broker holds the private key, is
  itself the SSH client, enforces host/principal/command policy, dials with
  host-key pinning, runs the command, and streams stdio back. No copyable
  private-key material reaches the agent.

## Central invariant

> Plaintext credentials never enter the agent's process, environment,
> filesystem, logs, or any data that could reach a model context.

A proxy token that leaks is inert anywhere except through the broker. Revoking a
proxy never touches the real credential; rotating the real credential never
changes the proxy's identity.

## Quickstart

```bash
git clone https://github.com/DOWingard/secret-agent
cd secret-agent
go build ./... && go test ./...     # build + unit and acceptance suites

# Watch the full proxy -> real-key swap, with proof the agent never sees the key.
# Both demos self-provision (generate throwaway keys, set their own env):
bash demo/api_demo.sh               # API-key egress injection  -> DEMO PASSED
bash demo/ssh_demo.sh               # mediated SSH signing       -> DEMO PASSED
```

## Requirements

- Go 1.25+.
- The only external dependency is `golang.org/x/crypto` (SSH client + known-hosts
  pinning). Everything else is the Go standard library; there is no external
  secrets backend and no database.

## Build

```bash
go build -o bin/secret-agent ./cmd/secret-agent
# optional demonstration targets:
go build -o bin/mock-upstream ./cmd/mock-upstream
go build -o bin/mock-sshd     ./cmd/mock-sshd
```

The result is a single static binary with subcommands.

## Configuration

All configuration comes from the environment. The broker **fails fast** at
startup if a required variable is missing — it never starts with a default for a
secret or key.

| Variable | Required | Purpose |
| --- | --- | --- |
| `SECRET_AGENT_MASTER_KEY` | yes | base64 of a 32-byte key that unseals the store; the agent never holds it |
| `SECRET_AGENT_ADMIN_TOKEN` | yes | authenticates developer admin operations |
| `SECRET_AGENT_KNOWN_HOSTS` | yes (for SSH) | path to the pinned target host keys |
| `SECRET_AGENT_STORE_PATH` | no | encrypted store path (default `data/store.enc`) |
| `SECRET_AGENT_AUDIT_PATH` | no | audit log path (default `data/audit.log`) |
| `SECRET_AGENT_EGRESS_ADDR` | no | egress listen address (default `127.0.0.1:8080`) |
| `SECRET_AGENT_SSH_SOCKET` | no | SSH control socket (default `run/ssh.sock`) |
| `SECRET_AGENT_ADMIN_SOCKET` | no | admin socket (default `run/admin.sock`) |

Generate a master key:

```bash
export SECRET_AGENT_MASTER_KEY="$(head -c32 /dev/urandom | base64)"
export SECRET_AGENT_ADMIN_TOKEN="$(head -c24 /dev/urandom | base64)"
export SECRET_AGENT_KNOWN_HOSTS="$HOME/.secret-agent/known_hosts"
```

## Run the broker

```bash
secret-agent serve
```

This starts three single-purpose listeners:

1. **Egress** — loopback TCP HTTP, agent-facing. The agent sends proxy tokens
   here in the `Authorization` header.
2. **SSH control** — unix socket, agent-facing. The `secret-agent ssh` wrapper
   connects here.
3. **Admin** — unix socket (mode `0600`), developer-facing. Provisioning and
   lifecycle operations, guarded by the admin token.

The admin subcommands below talk to the admin socket using
`SECRET_AGENT_ADMIN_TOKEN`. The agent cannot perform them: it lacks the admin
token and the `0600` admin socket.

## Workflow A — provisioning (developer)

Register an agent identity, store a real credential encrypted, and issue a proxy
bound to a policy.

```bash
# 1. Register an agent; this prints its agent token ONCE.
secret-agent register-agent
# -> {"id":"agent-XXXX","token":"<AGENT_TOKEN>"}

# 2a. Provision an API key + how to inject it.
secret-agent provision-api \
  --value "sk-live-REAL-KEY" \
  --target-base "https://api.example.com" \
  --header-name "Authorization" --header-tmpl "Bearer %s"
# -> {"id":"sec-XXXX","type":"api_key"}

# 2b. Or provision an SSH private key (read from a file so it stays off argv).
secret-agent provision-ssh --value @/path/to/id_ed25519 --ssh-user deploy
# -> {"id":"sec-YYYY","type":"ssh_key"}

# 3. Issue a proxy bound to an agent, a secret, a policy, and a TTL.
#    API: allow only GET under /v1/.
secret-agent issue --agent agent-XXXX --secret sec-XXXX --type api_key \
  --methods GET,POST --paths /v1/ --ttl 3600 --rate 60
# -> {"id":"px-XXXX","token":"<PROXY_TOKEN>"}   (token shown ONCE)

#    SSH: allow host web1 for principal deploy, optionally a forced command.
secret-agent set-host --name web1 --addr 10.0.0.5:22   # logical name -> dial addr
secret-agent issue --agent agent-XXXX --secret sec-YYYY --type ssh_key \
  --hosts web1 --principals deploy --ttl 3600
```

Hand the proxy token (and, for SSH, the agent token) to the agent. The real key
is never printed by any command.

## Workflow B-API — use (agent)

The agent's HTTP client only changes its base URL; the proxy token rides in the
same header a real key would:

```bash
curl -H "Authorization: Bearer <PROXY_TOKEN>" \
  http://127.0.0.1:8080/v1/things
```

The broker validates the proxy and policy, injects the real key, forwards over
the upstream's TLS, redacts the real key from the response, and returns only the
upstream payload.

## Workflow B-SSH — use (agent)

```bash
export SECRET_AGENT_SSH_SOCKET=run/ssh.sock
export SECRET_AGENT_AGENT_TOKEN="<AGENT_TOKEN>"
export SECRET_AGENT_PROXY_TOKEN="<PROXY_TOKEN>"

secret-agent ssh web1 "uptime"
```

The broker checks host/principal/command policy, dials `web1` with the held key
(pinning its host key from `SECRET_AGENT_KNOWN_HOSTS`), runs the command, and
streams stdio back. The agent never possesses the private key.

## Workflow C — incident / completion (developer)

```bash
secret-agent revoke --id px-XXXX        # proxy fails closed on next use
secret-agent rotate --secret sec-XXXX --value "sk-live-NEW-KEY"
secret-agent audit                      # tail recent audit records
```

Revoking a proxy does not touch the real credential. Rotating a real credential
leaves existing proxies working without reissue — a proxy references its secret by
id, so the same proxy token maps to the new key.

## Security model

- **Two trust domains on one host.** The broker (a separate OS user, preferred)
  holds the master key, real keys, the store, and the audit log. The agent holds
  only proxy tokens, its agent token, and the broker's addresses. Run the broker
  as a distinct OS user so the agent cannot read broker memory, the held SSH key,
  or the store's unsealing key. `root`/physical compromise of the host is out of
  scope.
- **Encrypted at rest.** All state is stored AES-256-GCM with a key derived
  (HKDF-SHA256) from the env master key; the on-disk layout is
  `salt || nonce || ciphertext`. Proxy tokens are persisted only as SHA-256
  hashes.
- **Fail closed.** Any ambiguity in policy, identity, expiry, or revocation
  results in denial. An empty allowlist denies.
- **No secrets in logs.** The audit record type cannot hold a secret value or a
  full proxy token; the rule is enforced by the type, not by discipline.
- **SSH host-key pinning is mandatory.** A missing or mismatched known-hosts
  entry fails the dial closed; the insecure host-key callback is never used.
- **No hand-rolled cryptography.** Only the Go standard library and
  `golang.org/x/crypto` are used.

## Test and demonstrate

```bash
go build ./... && go vet ./... && go test ./...   # unit + acceptance suite
bash demo/api_demo.sh                              # prints DEMO PASSED
bash demo/ssh_demo.sh                              # prints DEMO PASSED
```

`test/crossproc_test.go` is the rigorous proof of the invariant: the broker and
the agent run as separate OS processes, a real key is driven to a mock endpoint,
and the real key is found in none of the agent's environment, stdout, stderr, the
response payload, the audit log, or the broker's stdio — while the call returns
authenticated success with the correct key fingerprint. See `demo/README.md` for
what each demo line proves.

## Limitations (MVP)

- Egress buffers responses up to a size cap so the body can be scanned for the
  real key; large/streaming responses are out of scope.
- SSH is command execution with stdio streaming; interactive PTY sessions are not
  in this MVP.
- Process isolation (running the broker as a distinct OS user) is an operational
  step, not enforced by the binary.
- The egress agent leg is loopback HTTP (it carries proxy tokens, not real keys);
  the upstream leg is always HTTPS. Loopback TLS is a hardening option.
- Host-key pinning requires a pre-provisioned `known_hosts`; SSH dialing fails
  closed if it is missing.

## Subcommand reference

```
secret-agent serve                 run the broker (reads env config)
secret-agent register-agent        register an agent, print its token once
secret-agent provision-api         store an API key + injection descriptor
secret-agent provision-ssh         store an SSH private key (use --value @file)
secret-agent issue                 issue a proxy (policy + TTL) for an agent/secret
secret-agent revoke                revoke a proxy by id
secret-agent rotate                rotate a secret's value in place
secret-agent set-host              bind a logical SSH host name to a dial address
secret-agent audit                 tail recent audit records
secret-agent ssh HOST COMMAND...   agent-side mediated SSH client
```

## License

[MIT](LICENSE) © 2026 Derek Wingard
