#!/usr/bin/env bash
# ssh_demo.sh — end-to-end proof that an agent can run an SSH command on an allowed
# host through the broker, while the SSH private key never reaches the agent.
#
# The broker is the SSH client: it holds the private key, checks host/principal/
# command policy, dials the target with host-key pinning, runs the command, and
# streams stdio back. The agent runs `secret-agent ssh <host> <cmd>` and never
# possesses any copyable key material.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

WORK="$(mktemp -d)"
BIN="$WORK/bin"
mkdir -p "$BIN"
PIDS=()
cleanup() {
  for pid in "${PIDS[@]:-}"; do kill "$pid" 2>/dev/null || true; done
  rm -rf "$WORK"
}
trap cleanup EXIT

fail() { echo; echo "DEMO FAILED: $*" >&2; exit 1; }

echo "==> Building binaries"
go build -o "$BIN/secret-agent" ./cmd/secret-agent
go build -o "$BIN/mock-sshd"    ./cmd/mock-sshd

# --- generate the SSH keypair the broker will hold (the agent never sees it) ---
KEY="$WORK/id_ed25519"
ssh-keygen -t ed25519 -N "" -f "$KEY" -q
echo "==> Generated SSH keypair (private key will be held only by the broker)"

free_port() { python3 -c 'import socket;s=socket.socket();s.bind(("127.0.0.1",0));print(s.getsockname()[1]);s.close()'; }
SSHD_PORT="$(free_port)"
SSHD_ADDR="127.0.0.1:$SSHD_PORT"

echo "==> Starting mock SSH target on $SSHD_ADDR (authorizes the held key only)"
KH="$WORK/known_hosts"
SSHD_ADDR="$SSHD_ADDR" SSHD_AUTHORIZED_KEY="$KEY.pub" SSHD_KNOWN_HOSTS_OUT="$KH" "$BIN/mock-sshd" &
PIDS+=($!)
# Wait for the target to emit its known_hosts line.
for _ in $(seq 1 100); do [ -s "$KH" ] && break; sleep 0.1; done
[ -s "$KH" ] || fail "mock-sshd never published its host key"
echo "    pinned target host key in known_hosts"

# --- broker environment (the agent will NOT inherit the master key/admin token) ---
export SECRET_AGENT_MASTER_KEY="$(head -c32 /dev/urandom | base64)"
export SECRET_AGENT_ADMIN_TOKEN="demo-admin-$(head -c8 /dev/urandom | od -An -tx1 | tr -d ' \n')"
export SECRET_AGENT_KNOWN_HOSTS="$KH"
export SECRET_AGENT_STORE_PATH="$WORK/store.enc"
export SECRET_AGENT_AUDIT_PATH="$WORK/audit.log"
export SECRET_AGENT_EGRESS_ADDR="127.0.0.1:$(free_port)"
export SECRET_AGENT_SSH_SOCKET="$WORK/ssh.sock"
export SECRET_AGENT_ADMIN_SOCKET="$WORK/admin.sock"

echo "==> Starting broker (serve)"
"$BIN/secret-agent" serve &
PIDS+=($!)
for _ in $(seq 1 100); do [ -S "$SECRET_AGENT_ADMIN_SOCKET" ] && [ -S "$SECRET_AGENT_SSH_SOCKET" ] && break; sleep 0.1; done
[ -S "$SECRET_AGENT_SSH_SOCKET" ] || fail "broker ssh socket never appeared"

echo "==> Provisioning (developer side)"
AGENT_JSON="$("$BIN/secret-agent" register-agent)"
AGENT_ID="$(printf '%s' "$AGENT_JSON" | jq -r .id)"
AGENT_TOKEN="$(printf '%s' "$AGENT_JSON" | jq -r .token)"
echo "    registered agent: $AGENT_ID"

# Provision the private key from a file (@path) so it never appears on the command line.
SECRET_JSON="$("$BIN/secret-agent" provision-ssh --value "@$KEY" --ssh-user "$(id -un)")"
SECRET_ID="$(printf '%s' "$SECRET_JSON" | jq -r .id)"
echo "    provisioned SSH secret: $SECRET_ID (private key stored encrypted; not shown)"

# Bind the logical host name "web1" to the target's dial address.
"$BIN/secret-agent" set-host --name web1 --addr "$SSHD_ADDR" >/dev/null
echo "    bound logical host web1 -> $SSHD_ADDR"

PROXY_JSON="$("$BIN/secret-agent" issue --agent "$AGENT_ID" --secret "$SECRET_ID" --type ssh_key --hosts web1 --principals "$(id -un)" --ttl 3600)"
PROXY_TOKEN="$(printf '%s' "$PROXY_JSON" | jq -r .token)"
PROXY_ID="$(printf '%s' "$PROXY_JSON" | jq -r .id)"
echo "    issued SSH proxy (this is ALL the agent gets)"

# --- ACT AS THE AGENT: secret-agent ssh, no private key anywhere on the agent side ---
echo
echo "==> AGENT STEP: secret-agent ssh web1 'echo hello-from-broker'"
AGENT_OUT="$WORK/agent_out.txt"
env -i PATH="$PATH" \
  SECRET_AGENT_SSH_SOCKET="$SECRET_AGENT_SSH_SOCKET" \
  SECRET_AGENT_AGENT_TOKEN="$AGENT_TOKEN" \
  SECRET_AGENT_PROXY_TOKEN="$PROXY_TOKEN" \
  "$BIN/secret-agent" ssh web1 "echo hello-from-broker" > "$AGENT_OUT" 2>&1 || true
echo "    command output (streamed back through the broker):"
sed 's/^/      /' "$AGENT_OUT"

echo
echo "==> Verifying"
grep -q "ran on mock-sshd: echo hello-from-broker" "$AGENT_OUT" || fail "command did not run on the target"
echo "    [ok] the SSH command ran on the allowed host via the broker"

# No private key material on the agent side: not in output, and the agent env
# carried only tokens + socket path (never the key or a key file path).
if grep -q "BEGIN OPENSSH PRIVATE KEY" "$AGENT_OUT"; then fail "private key material in agent output"; fi
if grep -qF "$(cat "$KEY")" "$AGENT_OUT" 2>/dev/null; then fail "private key bytes in agent output"; fi
echo "    [ok] no private-key material in the agent's output"

# Policy deny: a disallowed host is refused at the broker.
env -i PATH="$PATH" \
  SECRET_AGENT_SSH_SOCKET="$SECRET_AGENT_SSH_SOCKET" \
  SECRET_AGENT_AGENT_TOKEN="$AGENT_TOKEN" \
  SECRET_AGENT_PROXY_TOKEN="$PROXY_TOKEN" \
  "$BIN/secret-agent" ssh db1 "echo nope" > "$WORK/deny_out.txt" 2>&1 || true
grep -qi "denied" "$WORK/deny_out.txt" || fail "disallowed host was not denied"
echo "    [ok] SSH to a disallowed host is denied at the broker"

# Revoke and confirm fail-closed.
"$BIN/secret-agent" revoke --id "$PROXY_ID" >/dev/null
env -i PATH="$PATH" \
  SECRET_AGENT_SSH_SOCKET="$SECRET_AGENT_SSH_SOCKET" \
  SECRET_AGENT_AGENT_TOKEN="$AGENT_TOKEN" \
  SECRET_AGENT_PROXY_TOKEN="$PROXY_TOKEN" \
  "$BIN/secret-agent" ssh web1 "echo after-revoke" > "$WORK/revoked_out.txt" 2>&1 || true
if grep -q "ran on mock-sshd" "$WORK/revoked_out.txt"; then fail "revoked SSH proxy still ran a command"; fi
echo "    [ok] revoked SSH proxy fails closed"

# Audit must contain an SSH record and no private key.
grep -q '"Kind":"ssh"' "$SECRET_AGENT_AUDIT_PATH" || fail "no SSH audit record written"
if grep -q "BEGIN OPENSSH PRIVATE KEY" "$SECRET_AGENT_AUDIT_PATH"; then fail "private key leaked into audit log"; fi
echo "    [ok] SSH operations are audited; audit log holds no key material"

echo
echo "DEMO PASSED"
