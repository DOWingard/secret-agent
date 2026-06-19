#!/usr/bin/env bash
# api_demo.sh — end-to-end proof that an agent can call a real HTTP API through
# the broker using ONLY a proxy token, while the real key never reaches the agent.
#
# The agent here is stock `curl`: nothing about the agent's tooling changes except
# the base URL it points at. The script prints, in order, the agent's command and
# environment (proxy only), the upstream's authenticated response + fingerprint,
# and a final scan proving the real key is absent from the agent's output and env.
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

# The real credential. It exists only here and in the broker/upstream — never in
# the agent's environment.
REAL_KEY="sk-live-DEMO-REAL-$(head -c6 /dev/urandom | od -An -tx1 | tr -d ' \n')"

echo "==> Building binaries"
go build -o "$BIN/secret-agent" ./cmd/secret-agent
go build -o "$BIN/mock-upstream" ./cmd/mock-upstream

# Compute the expected fingerprint (first 12 hex of sha256(real key)) to compare
# against what the upstream reports back.
EXPECTED_FP="$(printf '%s' "$REAL_KEY" | sha256sum | cut -c1-12)"

# --- pick free ports ---
free_port() { python3 -c 'import socket;s=socket.socket();s.bind(("127.0.0.1",0));print(s.getsockname()[1]);s.close()'; }
MOCK_PORT="$(free_port)"
EGRESS_PORT="$(free_port)"
MOCK_ADDR="127.0.0.1:$MOCK_PORT"
EGRESS_ADDR="127.0.0.1:$EGRESS_PORT"

echo "==> Starting mock upstream API on $MOCK_ADDR (holds the real key; returns only a fingerprint)"
MOCK_REAL_KEY="$REAL_KEY" MOCK_ADDR="$MOCK_ADDR" "$BIN/mock-upstream" &
PIDS+=($!)

# --- broker environment (the agent will NOT inherit this) ---
export SECRET_AGENT_MASTER_KEY="$(head -c32 /dev/urandom | base64)"
export SECRET_AGENT_ADMIN_TOKEN="demo-admin-$(head -c8 /dev/urandom | od -An -tx1 | tr -d ' \n')"
export SECRET_AGENT_KNOWN_HOSTS="$WORK/known_hosts"; : > "$SECRET_AGENT_KNOWN_HOSTS"
export SECRET_AGENT_STORE_PATH="$WORK/store.enc"
export SECRET_AGENT_AUDIT_PATH="$WORK/audit.log"
export SECRET_AGENT_EGRESS_ADDR="$EGRESS_ADDR"
export SECRET_AGENT_SSH_SOCKET="$WORK/ssh.sock"
export SECRET_AGENT_ADMIN_SOCKET="$WORK/admin.sock"

echo "==> Starting broker (serve)"
"$BIN/secret-agent" serve &
PIDS+=($!)

# Wait for the egress port and admin socket.
for _ in $(seq 1 100); do
  if curl -s -o /dev/null "http://$EGRESS_ADDR/" && [ -S "$SECRET_AGENT_ADMIN_SOCKET" ]; then break; fi
  sleep 0.1
done
[ -S "$SECRET_AGENT_ADMIN_SOCKET" ] || fail "broker admin socket never appeared"

echo "==> Provisioning (developer side, over the admin socket)"
AGENT_JSON="$("$BIN/secret-agent" register-agent)"
AGENT_ID="$(printf '%s' "$AGENT_JSON" | jq -r .id)"
echo "    registered agent: $AGENT_ID"

SECRET_JSON="$("$BIN/secret-agent" provision-api --value "$REAL_KEY" --target-base "http://$MOCK_ADDR")"
SECRET_ID="$(printf '%s' "$SECRET_JSON" | jq -r .id)"
echo "    provisioned API secret: $SECRET_ID (real key stored encrypted; not shown)"

PROXY_JSON="$("$BIN/secret-agent" issue --agent "$AGENT_ID" --secret "$SECRET_ID" --type api_key --methods GET --paths /verify --ttl 3600)"
PROXY_TOKEN="$(printf '%s' "$PROXY_JSON" | jq -r .token)"
echo "    issued proxy token (this is ALL the agent gets)"

# --- ACT AS THE AGENT: stock curl, environment carries ONLY the proxy token ---
echo
echo "==> AGENT STEP (stock curl; environment has the proxy token, NOT the real key)"
AGENT_ENV_FILE="$WORK/agent_env.txt"
# Build a minimal agent environment from scratch: only the proxy token + PATH.
echo "API_TOKEN=$PROXY_TOKEN" >  "$AGENT_ENV_FILE"
echo "PATH=$PATH"             >> "$AGENT_ENV_FILE"
echo "    agent environment:"
sed 's/^/      /' "$AGENT_ENV_FILE"
echo "    agent command: curl -H 'Authorization: Bearer \$API_TOKEN' http://$EGRESS_ADDR/verify"

AGENT_OUT="$WORK/agent_out.txt"
env -i PATH="$PATH" API_TOKEN="$PROXY_TOKEN" \
  curl -s -H "Authorization: Bearer $PROXY_TOKEN" "http://$EGRESS_ADDR/verify" > "$AGENT_OUT" 2>&1 || true

echo "    upstream response (via broker):"
sed 's/^/      /' "$AGENT_OUT"

# --- assertions ---
echo
echo "==> Verifying"
grep -q '"authenticated":true' "$AGENT_OUT" || fail "upstream did not authenticate (real key did not reach it through the broker)"
echo "    [ok] upstream authenticated the request (the real key reached it via the broker)"

grep -q "$EXPECTED_FP" "$AGENT_OUT" || fail "fingerprint mismatch: expected $EXPECTED_FP"
echo "    [ok] returned fingerprint matches sha256(real key): $EXPECTED_FP"

# The real key must appear in NONE of: agent output, agent environment, audit log.
if grep -qF "$REAL_KEY" "$AGENT_OUT";       then fail "real key found in the agent's output"; fi
if grep -qF "$REAL_KEY" "$AGENT_ENV_FILE";  then fail "real key found in the agent's environment"; fi
if grep -qF "$REAL_KEY" "$SECRET_AGENT_AUDIT_PATH"; then fail "real key found in the audit log"; fi
echo "    [ok] real key ABSENT from agent output, agent environment, and audit log"

# Replay: the proxy token sent directly at the upstream (bypassing the broker) is inert.
REPLAY_CODE="$(curl -s -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $PROXY_TOKEN" "http://$MOCK_ADDR/verify")"
[ "$REPLAY_CODE" = "401" ] || fail "proxy token authenticated directly against the upstream (expected 401, got $REPLAY_CODE)"
echo "    [ok] proxy token replayed off-broker is inert (HTTP $REPLAY_CODE)"

# Revoke and confirm fail-closed.
PROXY_ID="$(printf '%s' "$PROXY_JSON" | jq -r .id)"
"$BIN/secret-agent" revoke --id "$PROXY_ID" >/dev/null
REVOKED_CODE="$(curl -s -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $PROXY_TOKEN" "http://$EGRESS_ADDR/verify")"
[ "$REVOKED_CODE" != "200" ] || fail "revoked proxy still worked"
echo "    [ok] revoked proxy fails closed (HTTP $REVOKED_CODE)"

echo
echo "DEMO PASSED"
