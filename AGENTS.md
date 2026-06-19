# AGENTS.md — working in `secret-agent`

Instruction layer for any agent (human or AI) modifying this codebase. Read this
before changing code.

## 1. The central invariant (overrides everything)

> Plaintext credentials must never enter the agent's process, environment,
> filesystem, logs, or any data that could reach a model context.

Every change is subordinate to this. If a change could move a real API key or SSH
private key toward the agent side — a response, an error string, a log line, an
audit field — it is wrong until that path is closed. When in doubt, fail closed.

## 2. What this is

A single-host "secretless" credential broker. The broker holds real credentials
and exposes only **proxy tokens** to an agent. Two verticals:

- **API keys** are injected at network egress: the agent sends a proxy token to
  the broker, the broker swaps in the real key on the outbound request and
  **redacts** the real key from the response.
- **SSH keys** are used behind the boundary: the broker is the SSH client, holds
  the private key, enforces host/command policy, dials with host-key pinning, and
  streams stdio. No copyable key material reaches the agent.

## 3. Trust topology and the three listeners

Two trust domains on one host: the **broker** (holds the master key, real keys,
store, audit log) and the **agent** (holds only proxy tokens, its agent token,
and the broker's addresses). Separation is enforced by running the broker as a
distinct OS user plus unix-socket permissions; the real credentials only ever
exist in broker memory and the encrypted store.

Three single-purpose listeners, each a distinct trust relationship:

1. **Egress** — loopback TCP HTTP (`SECRET_AGENT_EGRESS_ADDR`). Agent-facing. The
   agent points its HTTP client base URL here and sends a proxy token in the
   normal `Authorization` header.
2. **SSH control** — unix socket (`SECRET_AGENT_SSH_SOCKET`). Agent-facing. The
   `secret-agent ssh` wrapper connects here with its agent token.
3. **Admin** — unix socket, mode `0600` (`SECRET_AGENT_ADMIN_SOCKET`).
   Developer-facing. Provision/issue/revoke/rotate/audit, guarded by the admin
   token. The agent cannot reach this: it lacks the admin token and the socket.

`root`/physical compromise of the host is out of scope.

## 4. Module map and dependency DAG

Strict bottom-up; no cycles. Add new code at the right layer.

```
config  crypto  policy  audit          (leaves: stdlib / x-crypto only)
            \      |
            store (imports crypto, policy)
              |
            proxy (imports store, crypto, policy)
            /        \
        egress       sshmed             (import proxy, policy, audit, store)
            \        /
            broker (imports all; composition root + admin API)
               |
        cmd/secret-agent (subcommand dispatch)
```

- `internal/config` — env loading, fail-fast. No default for any secret/key.
- `internal/crypto` — AES-256-GCM, HKDF-SHA256, tokens, constant-time compare.
  The only place cryptographic primitives are used. Do not hand-roll crypto.
- `internal/policy` — fail-closed HTTP/SSH evaluation + per-proxy rate limiter.
- `internal/store` — encrypted transactional store; on-disk layout
  `salt(16) || nonce(12) || GCM-ciphertext`. Two-method `Read`/`Write` surface.
- `internal/audit` — append-only JSONL. The `Record` type has no secret-bearing
  field; that is how the no-secrets-in-logs rule is enforced.
- `internal/proxy` — issue/resolve/revoke/rotate. `Resolve` fails closed.
- `internal/egress` — explicit API forwarder with response redaction.
- `internal/sshmed` — mediated SSH: framed protocol, server, dial (host-key
  pinning), thin client.
- `internal/broker` — opens store+audit, builds handlers, runs the 3 listeners,
  serves the admin API.
- `internal/mockapi`, `cmd/mock-upstream`, `cmd/mock-sshd`, `test/` — the shared
  demonstration target and the acceptance + cross-process suites.

## 5. Non-negotiable conventions

- **Fail closed everywhere.** Empty allowlist denies. Unknown token, expiry,
  revocation, or missing secret → `Resolve` returns an error and no secret.
- **No secrets in logs or errors.** Never `%v`/`%s` a secret value, private key,
  or full proxy token into an error or log line. Audit records carry ids and
  decisions only — never extend `audit.Record` with a value/key/token field.
- **SSH host keys are pinned.** Use `knownhosts`. Never
  `ssh.InsecureIgnoreHostKey`. A missing/mismatched pin fails the dial closed.
- **At rest is encrypted.** All persisted state goes through `store` (AES-256-GCM,
  key derived from the env master key). Proxy tokens are persisted only as
  SHA-256 hashes.
- **Secrets come only from the environment, validated at startup.** A missing
  required variable is a fatal error naming it (see `config.Load`).

## 6. Testing rules

- Tests are the contract; write them first. The acceptance suite (`test/`) maps
  one test per acceptance criterion; keep that mapping intact.
- The cross-process proof (`test/crossproc_test.go`) is the strongest guard:
  broker and agent run as separate OS processes and the agent's entire surface
  is searched for the real key. Do not weaken it.
- After changing a security-relevant path, prove the test catches a regression:
  break the code deliberately, confirm the relevant test fails, restore, confirm
  green.
- `go build ./... && go vet ./... && go test ./...` must be green. Run the two
  `demo/*.sh` scripts for an end-to-end sanity check; each prints `DEMO PASSED`.

## 7. How to run it

See `README.md` for the full operator and agent workflows (configure the
environment, start the broker, provision a credential, issue a proxy, use it).
