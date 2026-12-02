# Shared helpers for the sat-revocation shell scripts (source this file).
# Requires NESTED_DIR to be set.

# docker-compose.yaml requires KEEPER_PROTECT (from the .env set-env.sh writes);
# without it every docker compose command fails, so give it a placeholder for
# these read-only commands (it only matters when root-ca-keeper is created)
[ -f "$NESTED_DIR/.env" ] || export KEEPER_PROTECT="${KEEPER_PROTECT:-0s}"
DC="docker compose -f $NESTED_DIR/docker-compose.yaml"

# fetch_svid N OUT: write agentN's current workload X.509-SVID chain (DER,
# leaf first) to OUT. On failure prints why to stderr and returns 1, so a
# caller can report the satellite and go on with the others.
fetch_svid() {
  local n=$1 out=$2 json
  if ! json=$($DC exec -u 1001 -T nestedA-agent"$n" /opt/spire/bin/spire-agent api fetch x509 \
        -socketPath /opt/spire/sockets/workload_api.sock -output json < /dev/null 2>&1); then
    echo "agent$n: no SVID from its Workload API (agent down, identity revoked or entry removed): $(tail -1 <<< "$json")" >&2
    return 1
  fi
  if ! python3 -c '
import sys, json, base64
try:
    s = json.load(sys.stdin)["svids"][0]
except Exception:
    sys.exit(1)
sys.stdout.buffer.write(base64.b64decode(s.get("x509_svid") or s["x509Svid"]))' <<< "$json" > "$out"; then
    echo "agent$n: Workload API answered without an SVID" >&2
    return 1
  fi
}

# leader_state: the Leader's live state (smt-manager admin API, JSON)
leader_state() {
  $DC exec -T smt-manager /opt/sat/bin/smt-manager admin state < /dev/null
}

# leader_verify: stdin {"members": [<satnode status>, ...]} -> stdout the
# Leader's check of each member against the root it signed at the member's
# seq (smt-manager admin verify, read-only). stdin is passed through on purpose.
leader_verify() {
  $DC exec -T smt-manager /opt/sat/bin/smt-manager admin verify
}
