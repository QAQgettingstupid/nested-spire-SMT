#!/bin/bash
# Apply netem to one bridge and verify it with ping, step by step.
# netem is left in place afterwards; clear it yourself with netem-link.sh clear.
#
# Usage:
#   sudo bash scripts/verify-netem.sh <bridge> <netem params...>
# Examples:
#   sudo bash scripts/verify-netem.sh br-ground delay 30ms loss 2%
#   sudo bash scripts/verify-netem.sh br-space  delay 10ms
#   sudo bash scripts/verify-netem.sh br-ground loss 100%
#   sudo COUNT=2000 INTERVAL=0.02 bash scripts/verify-netem.sh br-ground delay 30ms loss 2%
#
# How to read the result (netem runs once per direction):
#   RTT              ~= 2 x delay
#   ping loss        ~= 1 - (1 - loss)^2      e.g. loss 2% -> ~4%
#   tc dropped / pkt ~= loss                  (one direction)

set -e

DIR="$( cd "$( dirname "${BASH_SOURCE[0]}" )" && pwd )"

BR=$1
if [ -z "$BR" ] || [ $# -lt 2 ]; then
  echo "usage: $0 <bridge> <netem params...>"
  exit 1
fi
shift

# Number of pings and the gap between them (seconds); override from the command line
COUNT=${COUNT:-500}
INTERVAL=${INTERVAL:-0.05}

# Pick a ping pair whose traffic only crosses this bridge
case $BR in
  br-ground) SRC=nested-spire-root-server-1;    DST=root-agent ;;
  br-space)  SRC=nested-spire-nestedA-agent1-1; DST=nestedA-server ;;
  *)
    echo "unknown bridge: $BR (use br-ground or br-space)"
    exit 1
    ;;
esac

if [ "$(id -u)" -ne 0 ]; then
  echo "must be run as root (sudo)"
  exit 1
fi

if ! docker inspect "$SRC" >/dev/null 2>&1; then
  echo "container $SRC is not running, run scripts/set-env.sh first"
  exit 1
fi

# A baseline is only meaningful without netem; let the user clear it themselves
if bash "$DIR"/netem-link.sh show "$BR" | grep -q netem; then
  echo "$BR already has netem applied. Clear it first:"
  echo "  sudo bash scripts/netem-link.sh clear $BR"
  exit 1
fi

ping-from() {
  # ping exits non-zero when packets are lost; that is a result, not an error
  docker run --rm --network container:"$SRC" nicolaka/netshoot \
    ping -c "$1" -i "$2" -q "$DST" || true
}

echo "######## 1. 基準值（尚未加 netem）：$SRC -> $DST"
ping-from 20 0.2

echo
echo "######## 2. 套用 netem：$BR $*"
bash "$DIR"/netem-link.sh set "$BR" "$@"

echo
echo "######## 3. 確認設定"
bash "$DIR"/netem-link.sh show "$BR" | grep -E '^==|qdisc'

echo
echo "######## 4. 加上 netem 後再量（$COUNT 次，間隔 ${INTERVAL}s）"
ping-from "$COUNT" "$INTERVAL"

echo
echo "######## 5. 單向計數（dropped / pkt）"
bash "$DIR"/netem-link.sh show "$BR" | grep -E '^==|Sent'

echo
echo "######## 6. netem 仍在生效中，要移除請手動執行："
echo "  sudo bash scripts/netem-link.sh clear $BR"
