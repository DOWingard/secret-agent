# secret-agent demos

Two runnable, self-checking demonstrations that a real agent can *use* a real
credential through the broker while the plaintext credential never reaches the
agent. Each script builds the binaries, starts a real broker and a real target,
acts as the agent, verifies the outcome, and prints `DEMO PASSED` or
`DEMO FAILED`.

Prerequisites: Go 1.25+, and the shell tools `curl`, `jq`, `ssh-keygen`, and
`python3` (used only to pick free ports). No root and no system SSH server are
required — the demos start their own in-process targets.

Run from anywhere:

```bash
bash demo/api_demo.sh
bash demo/ssh_demo.sh
```

## api_demo.sh — HTTP API key via egress injection

The agent is **stock `curl`**: the only thing that changes versus calling the API
directly is the base URL (it points at the broker). The agent's environment holds
a proxy token and nothing else.

What the output proves, line by line:

- **Starting mock upstream API …** — a standalone API process holds the real key.
  It only ever returns a *fingerprint* (a hash prefix) on success, so even the
  success artifact cannot leak the credential.
- **Provisioning …** — the developer registers an agent, stores the real key
  encrypted, and issues a proxy token. The real key is never printed.
- **AGENT STEP …** — the agent's environment is printed: it contains the proxy
  token, not the real key. `curl` sends the proxy token in the normal
  `Authorization` header to the broker.
- **upstream response (via broker)** — `{"authenticated":true,"key_fp":…}`: the
  broker injected the real key, the upstream accepted it, and only the response
  (no key) came back.
- **[ok] upstream authenticated …** — the real key reached the upstream through
  the broker.
- **[ok] returned fingerprint matches sha256(real key)** — the *correct* key went
  through, proven by comparing the upstream's fingerprint to a locally computed
  one.
- **[ok] real key ABSENT …** — the real key appears in none of the agent's
  output, the agent's environment, or the audit log.
- **[ok] proxy token replayed off-broker is inert (HTTP 401)** — sending the proxy
  token straight at the upstream, bypassing the broker, is rejected.
- **[ok] revoked proxy fails closed** — after revocation the same call stops
  working; the underlying key is untouched.

## ssh_demo.sh — SSH key via mediated session

The broker is the SSH client. It holds the private key, enforces policy, dials
the target with host-key pinning, runs the command, and streams stdio back. The
agent runs `secret-agent ssh <host> <command>` and never holds copyable key
material.

What the output proves:

- **Generated SSH keypair …** — the private key is generated for the broker to
  hold; it is provisioned from a file path (`@file`) so it never appears on a
  command line.
- **Starting mock SSH target …** — a target process authorizes only the held key
  and publishes its host key so the broker can pin it (no `InsecureIgnoreHostKey`).
- **bound logical host web1 → …** — the agent and policy refer to the logical
  name `web1`; the broker maps it to the real dial address.
- **AGENT STEP: secret-agent ssh web1 …** — the agent's environment carries only
  its agent token, the proxy token, and the control-socket path.
- **command output …** — the command ran on the target and its output streamed
  back through the broker.
- **[ok] no private-key material in the agent's output** — the key never crossed
  the boundary.
- **[ok] SSH to a disallowed host is denied at the broker** — a host outside the
  policy is refused before any connection to a target.
- **[ok] revoked SSH proxy fails closed** — after revocation the mediated session
  stops working.
- **[ok] SSH operations are audited; audit log holds no key material** — every
  operation is recorded, and the audit log never contains the key.

## The binaries the demos use

- `secret-agent` — the broker (`serve`) and its clients (`ssh`, plus the admin
  subcommands `register-agent`, `provision-api`, `provision-ssh`, `issue`,
  `revoke`, `rotate`, `set-host`, `audit`).
- `mock-upstream` — a standalone third-party HTTP API that accepts one real key
  and returns only a fingerprint.
- `mock-sshd` — a minimal SSH target that authorizes one public key and runs
  commands.
