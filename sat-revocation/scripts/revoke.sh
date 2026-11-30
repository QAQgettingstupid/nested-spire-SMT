#!/bin/bash
# Revoke on the Leader satellite. Revocation is a Leader-only operation: the
# admin API is a unix socket inside the Leader's smt-manager container, so the
# command runs there (docker exec). Member satellites cannot reach it.
#   bash scripts/revoke.sh identity agent3     revoke agent3's workload identity: its leaf leaves
#                                              the tree and its entry is removed from SPIRE
#                                              (nestedA-server stops issuing for it)
#   bash scripts/revoke.sh cert agent3         revoke only agent3's current workload certificate
#                                              (tree only; SPIRE keeps issuing to the identity)
#   bash scripts/revoke.sh unrevoke agent3     lift the identity revocation (entry recreated in SPIRE)
#   bash scripts/revoke.sh state               print the Leader's tree state
# Revoking in SPIRE directly works too and reaches the tree at once:
#   spire-server agent ban / agent evict / entry delete / entry update (on nestedA-server)
set -e
NESTED_DIR=${NESTED_DIR:-$HOME/spire/spire-tutorials/docker-compose/nested-spire}
# container prefix = compose project: COMPOSE_PROJECT_NAME, else the deployment folder's name
PROJECT=${COMPOSE_PROJECT_NAME:-$(basename "${NESTED_DIR%/}")}
ADMIN="docker exec ${PROJECT}-smt-manager-1 /opt/sat/bin/smt-manager admin"
ACTION=$1; SAT=$2
ID="spiffe://example.org/nestedA/$SAT/workload"

case $ACTION in
  identity) $ADMIN revoke -spiffe-id "$ID"; echo ;;
  cert)
    leaf=$(python3 -c "import json; print(json.load(open('$NESTED_DIR/telemetry/$SAT/$SAT.json'))['leaf'])")
    $ADMIN revoke -leaf "$leaf"; echo ;;
  unrevoke) $ADMIN unrevoke -spiffe-id "$ID" && echo "unrevoked $ID" ;;
  state) $ADMIN state | python3 -c 'import sys,json; s=json.load(sys.stdin); print("update #%d root %s.. leaves %d revoked ids %s revoked certs %d" % (s["root"]["seq"], s["root"]["root"][:16], len(s["leaves"]), s["revoked_ids"], len(s["revoked_leaves"])))' ;;
  *) echo "usage: $0 identity|cert|unrevoke <agentN> | state"; exit 1 ;;
esac
