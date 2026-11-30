#!/bin/bash
# Compare independent views of the revocation tree:
#   SPIRE   - Workload-SVIDs: what each member's Workload API serves now (openssl hash)
#           - Agent-SVIDs: serials nestedA-server records for its attested agents
#   Leader  - smt-manager's LIVE state, and its check of every member against
#             the roots it signed (admin API inside the Leader container)
#   Members - telemetry/agentN/agentN.json (workload role) and agentN-agent.json (agent role):
#             what each satellite reports it holds (leaf, PoI, signed root)
#
# The member's report is not taken on its word, and the tree does not have to
# stand still while this runs: all status files are sent to the Leader
# ("smt-manager admin verify"), which looks up the root it signed at the seq
# the member holds (current one or one of the last 5000 kept in history) and
# checks that the member's signed root is exactly that one and that the
# member's leaf + PoI rebuild it (vcer.Verify, the same check members make on
# each other). So a member one or two updates behind is still checked
# properly, at any time scale (x30: the tree moves about once a second).
#
# Result per row (first match wins):
#   NO SVID / REVOKED   SPIRE serves nothing, or the certificate / identity is revoked
#   MISMATCH            epoch differs, member ahead of the Leader or without a root,
#                       its root differs from what the Leader signed, its PoI does not
#                       rebuild that root, it holds another certificate than SPIRE serves
#                       or SPIRE's certificate is not in the tree (after one recheck of that
#                       satellite 3 s later: a rotation may have been in flight), or it is
#                       below the revocation floor with a root older than the round - 5 s
#   UNCHECKED           the Leader no longer keeps the root the member holds (neither OK nor MISMATCH)
#   OK                  otherwise ("behind N" when it is N updates behind the Leader)
# Exit status 1 if any row is MISMATCH (UNCHECKED alone: 0, with a note).
#
# Usage: bash scripts/check-smt.sh
#   NESTED_DIR=<path to nested-spire> overrides the deployment location.

DIR="$( cd "$( dirname "${BASH_SOURCE[0]}" )" && pwd )"
NESTED_DIR=${NESTED_DIR:-$HOME/spire/spire-tutorials/docker-compose/nested-spire}
source "$DIR/lib-svid.sh"
T=$NESTED_DIR/telemetry
TMP=$(mktemp -d); trap 'rm -rf "$TMP"' EXIT

# first line: which deployment this is (.env written by set-env.sh <profile>)
envval() { [ -f "$NESTED_DIR/.env" ] && sed -n "s/^$1=//p" "$NESTED_DIR/.env" | tail -1; }
echo "deployment: profile $(envval PROFILE || true), time scale x$(envval TIME_SCALE || true), commit $(envval GIT_COMMIT || true)"

now_ms() { date +%s%3N; }

# fetch_one N OUTDIR: agentN's served SVID (serial + openssl leaf hash) -> OUTDIR/served/agentN,
# its status files -> OUTDIR/tele/agentN/
fetch_one() {
  local n=$1 out=$2 serial leaf
  mkdir -p "$out/served" "$out/tele/agent$n" "$out/err"
  if fetch_svid "$n" "$out/agent$n.der" 2> "$out/err/agent$n"; then
    serial=$(openssl x509 -inform DER -in "$out/agent$n.der" -noout -serial | cut -d= -f2)
    leaf=$(openssl x509 -inform DER -in "$out/agent$n.der" -outform DER | sha256sum | cut -d' ' -f1)
    echo "agent$n $serial $leaf" > "$out/served/agent$n"
  else
    echo "agent$n - -" > "$out/served/agent$n"
  fi
  cp "$T/agent$n"/agent*.json "$out/tele/agent$n/" 2>/dev/null
}

# verify_members OUTDIR: every status file of OUTDIR/tele -> the Leader's check -> OUTDIR/verify.json
verify_members() {
  python3 - "$1/tele" <<'PY' | leader_verify > "$1/verify.json" 2> "$1/verify.err"
import glob, json, os, sys
members = []
for f in sorted(glob.glob(os.path.join(sys.argv[1], "agent*", "agent*.json"))):
    try:
        members.append(json.load(open(f)))
    except (OSError, ValueError):
        pass
json.dump({"members": members}, sys.stdout)
PY
}

# one round: Leader state, SVIDs (4 at a time), agent list, status files, the Leader's check
do_round() {
  local out=$1; shift
  mkdir -p "$out"
  now_ms > "$out/start_ms"
  if ! leader_state > "$out/leader.json" 2> "$out/leader.err"; then
    echo "cannot read the Leader's state (is smt-manager running?): $(cat "$out/leader.err")"
    exit 1
  fi
  local i=0 n
  for n in "$@"; do
    fetch_one "$n" "$out" &
    i=$((i+1)); [ $((i % 4)) -eq 0 ] && wait
  done
  wait
  cat "$out"/err/* 2>/dev/null >&2
  $DC exec -T nestedA-server /opt/spire/bin/spire-server agent list < /dev/null > "$out/agents"
  verify_members "$out"
  if [ ! -s "$out/verify.json" ]; then
    echo "the Leader's verify failed (smt-manager without the 'admin verify' command? rebuild it with set-env.sh): $(cat "$out/verify.err")"
    exit 1
  fi
}

cat > "$TMP/judge.py" <<'PY'
import json, os, re, sys

base, recheck, mode = sys.argv[1], sys.argv[2], sys.argv[3]   # mode: first | final
norm = lambda s: "%032X" % int(s, 16)  # openssl drops leading zero bytes

def load_round(d):
    if not os.path.isdir(d):
        return None
    r = {"leader": json.load(open(os.path.join(d, "leader.json"))),
         "start_ms": int(open(os.path.join(d, "start_ms")).read().strip()),
         "agents": open(os.path.join(d, "agents")).read(),
         "verify": {(m["name"], m["role"]): m for m in json.load(open(os.path.join(d, "verify.json")))["members"]},
         "served": {}, "dir": d}
    sd = os.path.join(d, "served")
    for f in os.listdir(sd):
        name, serial, leaf = open(os.path.join(sd, f)).read().split()
        r["served"][name] = (serial, leaf)
    return r

def status_file(rd, sat, kind):
    name = sat if kind == "workload" else sat + "-agent"
    try:
        return json.load(open(os.path.join(rd["dir"], "tele", sat, name + ".json")))
    except (OSError, ValueError):
        return {}

B, R = load_round(base), load_round(recheck)
rows_out, rotating = [], set()

def judge(rd, sat, final):
    leader = rd["leader"]
    tree = {l["leaf"]: l for l in leader["leaves"]}
    revoked_serials = {l["serial"]: l.get("revoked_why", "revoked") for l in leader["revoked_leaves"]}
    revoked_ids = set(leader["revoked_ids"])
    spire_agents = {m[0]: format(int(m[1]), "032X")
                    for m in re.findall(r"SPIFFE ID\s*:\s*(\S+).*?Serial number\s*:\s*(\d+)", rd["agents"], re.S)}
    serial, leaf = rd["served"].get(sat, ("-", "-"))
    st_w, st_a = status_file(rd, sat, "workload"), status_file(rd, sat, "agent")
    rows = [("workload", None if serial == "-" else norm(serial), leaf, st_w, f"spiffe://example.org/nestedA/{sat}/workload"),
            ("agent", spire_agents.get(st_a.get("spiffe_id")), st_a.get("leaf", ""), st_a, st_a.get("spiffe_id"))]
    out = []
    for kind, ser, lf, s, sid in rows:
        v = rd["verify"].get((sat, kind)) or {}
        in_tree = bool(ser) and lf in tree and tree[lf]["serial"] == ser and tree[lf].get("kind") == kind
        holds = bool(ser) and s.get("leaf") == lf and s.get("serial") == ser
        hist, mseq = v.get("history"), v.get("member_seq")
        poi = {True: "ok", False: "FAIL"}.get(v.get("poi_rebuilds"), "-")
        note, res, rot = "", None, False
        if not ser:
            res = "NO SVID" if kind == "workload" else "MISMATCH: SPIRE has no attested agent for this satellite"
            if kind == "workload" and sid in revoked_ids:
                res = "REVOKED (identity revoked: SPIRE issues nothing)"
        elif ser in revoked_serials:
            res = f"REVOKED ({revoked_serials[ser]})"
        elif sid in revoked_ids:
            res = "REVOKED (identity)"
        elif not s or not v:
            res = "MISMATCH: no status file from the satellite (satnode not running?)"
        elif hist == "epoch-mismatch":
            res = f"MISMATCH: satellite holds a root of epoch {s.get('root', {}).get('epoch')}, Leader is on {leader['root']['epoch']}"
        elif hist == "ahead":
            res = f"MISMATCH: satellite holds root #{mseq}, newer than the Leader's #{leader['root']['seq']}"
        elif hist == "no-root":
            res = "MISMATCH: satellite holds no root"
        elif hist == "not-kept":
            res = f"UNCHECKED: the Leader no longer keeps root #{mseq}"
        elif v.get("root_match") is False:
            res = f"MISMATCH: satellite's root #{mseq} differs from the one the Leader signed"
        elif v.get("poi_rebuilds") is False:
            res = f"MISMATCH: satellite's PoI does not rebuild root #{mseq}"
        elif not holds or not in_tree:
            if not final:
                rot = True
                res = "(rotating: rechecked below)"
            elif not holds:
                res = "MISMATCH: satellite holds another certificate than SPIRE serves"
            else:
                res = "MISMATCH: the certificate SPIRE serves is not in the Leader's tree"
        elif v.get("below_floor") and int(s.get("root", {}).get("time_ms") or 0) < rd["start_ms"] - 5000:
            res = (f"MISMATCH: satellite {v.get('behind')} updates behind, below the revocation floor "
                   f"#{leader['root'].get('last_revoke')} (peers reject it)")
        else:
            res = "OK"
            if (v.get("behind") or 0) > 0:
                note = f" (behind {v['behind']})"
        out.append((sat, kind, ser, in_tree, holds, mseq, hist, poi, res + note, rot))
    return out

sats = sorted(B["served"], key=lambda s: int(s[5:]))
for sat in sats:
    rows = judge(B, sat, final=False)
    if mode == "final" and R and sat in R["served"] and any(r[9] for r in rows):
        rows = [r[:8] + (r[8] + "  [rechecked 3 s later]",) + (False,) for r in judge(R, sat, final=True)]
    rows_out.extend(rows)
    if any(r[9] for r in rows):
        rotating.add(sat)

if mode == "first":
    print(" ".join(sorted(rotating, key=lambda s: int(s[5:]))))
    sys.exit(0)

lroot = B["leader"]["root"]
kinds = {}
for l in B["leader"]["leaves"]:
    kinds[l.get("kind", "?")] = kinds.get(l.get("kind", "?"), 0) + 1
print(f"Leader (live): update #{lroot['seq']}  root {lroot['root'][:16]}..  live leaves {len(B['leader']['leaves'])} {kinds}  "
      f"revoked ids {sorted(B['leader']['revoked_ids']) or '-'}")
print(f"\n{'sat':7} {'kind':8} {'serial (SPIRE)':34} {'in tree':8} {'member holds':13} {'member root':12} {'PoI':5} {'result'}")
results = []
for sat, kind, ser, in_tree, holds, mseq, hist, poi, res, _ in rows_out:
    results.append(res)
    root_col = f"#{mseq} {hist}" if mseq is not None else "-"
    print(f"{sat:7} {kind:8} {(ser or '-'):34} {str(in_tree):8} {('same' if holds else 'DIFF'):13} "
          f"{root_col:12} {poi:5} {res}")

bad = [r for r in results if r.startswith("MISMATCH")]
unchecked = [r for r in results if r.startswith("UNCHECKED")]
print(f"\nRESULT: {sum(r.startswith('OK') for r in results)} OK, {sum(r.startswith('REVOKED') for r in results)} REVOKED, "
      f"{sum(r.startswith('NO SVID') for r in results)} NO SVID, {len(unchecked)} UNCHECKED, {len(bad)} MISMATCH")
if unchecked and not bad:
    print("  UNCHECKED: those satellites hold a root older than the Leader's history (5000 updates); "
          "they could not be checked, which is not a failure")
sys.exit(1 if bad else 0)
PY

do_round "$TMP/r1" 1 2 3 4 5 6 7
# rows that look like a rotation in flight: recheck only those satellites once, 3 s later
again=$(python3 "$TMP/judge.py" "$TMP/r1" "$TMP/r2" first)
if [ -n "$again" ]; then
  echo "rotation in flight for: $again (rechecking those in 3 s)"
  sleep 3
  # shellcheck disable=SC2086
  do_round "$TMP/r2" ${again//agent/}
fi
python3 "$TMP/judge.py" "$TMP/r1" "$TMP/r2" final
