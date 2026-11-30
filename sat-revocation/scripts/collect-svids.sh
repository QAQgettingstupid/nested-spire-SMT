#!/bin/bash
# Fetch the current X.509-SVID of every nestedA member satellite (agent1..7)
# through the Workload API and save it as DER (leaf + intermediate chain).
# Also prints the leaf hash computed independently with openssl, so it can be
# compared with the Go program's LeafHash(cert.Raw).
# A satellite without an SVID (agent down, identity revoked) is reported and
# skipped; the exit status is 1 if any was skipped.
#
# Usage: bash scripts/collect-svids.sh [out-dir]          (default: ./svids)
#   NESTED_DIR=<path to nested-spire> overrides the compose project location.

DIR="$( cd "$( dirname "${BASH_SOURCE[0]}" )" && pwd )"
NESTED_DIR=${NESTED_DIR:-$HOME/spire/spire-tutorials/docker-compose/nested-spire}
source "$DIR/lib-svid.sh"
OUT=${1:-./svids}
mkdir -p "$OUT"

missing=0
for n in 1 2 3 4 5 6 7; do
  rm -f "$OUT/agent$n.der"
  if ! fetch_svid "$n" "$OUT/agent$n.der.tmp"; then
    rm -f "$OUT/agent$n.der.tmp"
    missing=$((missing+1))
    continue
  fi
  mv "$OUT/agent$n.der.tmp" "$OUT/agent$n.der"
  # openssl reads only the first certificate of the chain: the leaf
  leaf_hash=$(openssl x509 -inform DER -in "$OUT/agent$n.der" -outform DER | sha256sum | cut -d' ' -f1)
  echo "agent$n  openssl leaf sha256 = $leaf_hash"
done
echo "saved to $OUT ($((7-missing))/7 satellites)"
[ "$missing" -eq 0 ]
