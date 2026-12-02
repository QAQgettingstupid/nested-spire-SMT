#!/bin/bash
# Check that the RUNNING revocation tree (the Leader's smt-manager) holds, for
# each member satellite's current workload X.509-SVID, a leaf equal to the
# SHA-256 of that certificate's DER bytes.
#
# For every member satellite (agent1..7):
#   expected = sha256 of the leaf certificate DER, computed with openssl only
#              (from the SVID its Workload API serves now)
#   actual   = the leaf the Leader's live tree holds for that serial
#              (smt-manager admin state, read inside the Leader container)
# A second Workload API fetch afterwards confirms the certificate was not
# rotated in between (same serial).
#
# Result per satellite:
#   MATCH        leaf in the live tree == openssl hash
#   FAIL         leaf in the live tree differs from the openssl hash
#   NOT IN TREE  the serial has no live leaf (REVOKED: with the reason); only
#                after fetching the SVID again up to 3 times (it may just
#                have rotated)
#   NO SVID      the Workload API served nothing (agent down / identity revoked)
#
# Usage: bash scripts/verify-leaf-hashes.sh
#   NESTED_DIR=<path to nested-spire> overrides the deployment location.

DIR="$( cd "$( dirname "${BASH_SOURCE[0]}" )" && pwd )"
NESTED_DIR=${NESTED_DIR:-$HOME/spire/spire-tutorials/docker-compose/nested-spire}
source "$DIR/lib-svid.sh"
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

if ! leader_state > "$TMP/leader.json" 2> "$TMP/err"; then
  echo "cannot read the Leader's state (is smt-manager running?): $(cat "$TMP/err")"
  exit 1
fi

# is this serial in the Leader's state file (live or revoked)?
known_serial() {
  python3 -c '
import json, sys
st = json.load(open(sys.argv[1])); s = "%032X" % int(sys.argv[2], 16)
sys.exit(0 if s in {l["serial"] for l in st["leaves"] + st["revoked_leaves"]} else 1)' "$1" "$2"
}

# 1. fetch the live SVIDs and compute the expected values with openssl only.
# The Leader's state is read right after each fetch. At the x30 scale an SVID
# is replaced about every 15 s, so one may be fetched just as it rotates:
# when its serial is not in the tree (live or revoked), fetch it again and
# re-read the tree, up to 3 times, before calling it NOT IN TREE.
: > "$TMP/expected"
for n in 1 2 3 4 5 6 7; do
  tries=0
  while :; do
    tries=$((tries+1))
    if ! fetch_svid "$n" "$TMP/agent$n.der"; then
      echo "agent$n - - - $TMP/leader.json $tries" >> "$TMP/expected"
      break
    fi
    serial=$(openssl x509 -inform DER -in "$TMP/agent$n.der" -noout -serial | cut -d= -f2)
    leaf=$(openssl x509 -inform DER -in "$TMP/agent$n.der" -outform DER | sha256sum | cut -d' ' -f1)
    chain=$(sha256sum "$TMP/agent$n.der" | cut -d' ' -f1)
    leader_state > "$TMP/leader-$n.json" 2>/dev/null || cp "$TMP/leader.json" "$TMP/leader-$n.json"
    if known_serial "$TMP/leader-$n.json" "$serial" || [ "$tries" -ge 3 ]; then
      echo "agent$n $serial $leaf $chain $TMP/leader-$n.json $tries" >> "$TMP/expected"
      break
    fi
    sleep 1
  done
done

# 2. second fetch: was any certificate rotated while we looked?
: > "$TMP/now"
for n in 1 2 3 4 5 6 7; do
  s=-
  fetch_svid "$n" "$TMP/now$n.der" 2>/dev/null && s=$(openssl x509 -inform DER -in "$TMP/now$n.der" -noout -serial | cut -d= -f2)
  echo "agent$n $s" >> "$TMP/now"
done

# 3. compare with the live tree
python3 - "$TMP/leader.json" "$TMP/expected" "$TMP/now" <<'PY'
import json, sys
st = json.load(open(sys.argv[1]))
norm = lambda s: s if s == "-" else "%032X" % int(s, 16)  # openssl drops leading zero bytes
now = {k: norm(v) for k, v in (line.split() for line in open(sys.argv[3]))}
r = st["root"]
print(f"Leader live tree: update #{r['seq']}  root {r['root'][:16]}..  {len(st['leaves'])} live leaves "
      f"(each satellite is checked against the tree read right after its SVID was fetched)\n")
print(f"{'sat':7} {'serial':34} {'openssl-leaf':18} {'tree-leaf':18} {'result':12} rotated?")
count = {}
for line in open(sys.argv[2]):
    name, serial, leaf, chain, lfile, tries = line.split()
    s_st = json.load(open(lfile))   # the Leader's state read right after this fetch
    live = {l["serial"]: l for l in s_st["leaves"]}
    revoked = {l["serial"]: l for l in s_st["revoked_leaves"]}
    serial = norm(serial)
    if serial == "-":
        res, tleaf = "NO SVID", "-"
    elif serial in live:
        tleaf = live[serial]["leaf"]
        res = "MATCH" if tleaf == leaf and tleaf != chain else "FAIL"
    else:
        tleaf = "-"
        res = "NOT IN TREE"
        if serial in revoked:
            res = "REVOKED"
    count[res] = count.get(res, 0) + 1
    rot = "no" if now.get(name) == serial else f"yes (now {now.get(name)})"
    extra = f"  ({revoked[serial].get('revoked_why', '')})" if res == "REVOKED" else ""
    if int(tries) > 1:
        extra += f"  [fetched {tries} times: rotated while checking]"
    print(f"{name:7} {serial:34} {leaf[:16] + '..':18} {tleaf[:16] + '..' if tleaf != '-' else '-':18} {res:12} {rot}{extra}")
print("\nnegative control: a MATCH also requires the tree leaf to differ from sha256 of the whole chain (leaf+intermediate)")
print("result: " + ", ".join(f"{v} {k}" for k, v in sorted(count.items())))
sys.exit(1 if count.get("FAIL") else 0)
PY
