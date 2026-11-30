#!/bin/bash
# Apply netem to every veth attached to a bridge, so a whole link type is shaped at once.
# netem runs on the host-side veth egress, i.e. packets delivered to each container,
# so each direction is delayed once (delay 30ms -> RTT ~60ms).
#
# Usage:
#   sudo bash scripts/netem-link.sh set   <bridge> <netem params...>
#   sudo bash scripts/netem-link.sh clear <bridge>
#   sudo bash scripts/netem-link.sh show  <bridge>
# Example:
#   sudo bash scripts/netem-link.sh set br-ground delay 30ms loss 2%
#   sudo bash scripts/netem-link.sh set br-space  delay 10ms
#
# veths are recreated with the containers, so re-run "set" after every restart.

set -e

ACTION=$1
BR=$2

if [ -z "$ACTION" ] || [ -z "$BR" ]; then
  echo "usage: $0 set|clear|show <bridge> [netem params...]"
  exit 1
fi
shift 2

if [ "$(id -u)" -ne 0 ]; then
  echo "must be run as root (sudo)"
  exit 1
fi

DEVS=$(ip -o link show master "$BR" | awk -F': ' '{print $2}' | cut -d@ -f1)
if [ -z "$DEVS" ]; then
  echo "no interfaces attached to $BR"
  exit 1
fi

for dev in $DEVS; do
  case $ACTION in
    set)
      tc qdisc replace dev "$dev" root netem "$@"
      echo "$dev: netem $*"
      ;;
    clear)
      tc qdisc del dev "$dev" root 2>/dev/null || true
      echo "$dev: cleared"
      ;;
    show)
      echo "== $dev"
      tc -s qdisc show dev "$dev"
      ;;
    *)
      echo "unknown action: $ACTION"
      exit 1
      ;;
  esac
done
