#!/bin/bash
# Old name of "satctl.py matrix": the latest mTLS + PoI revocation-check
# results between the member satellites' workloads (row = satellite that
# dialed, column = peer). Results older than 50 s are marked with * and rows
# of satellites that stopped writing their status are marked STALE, so a
# paused satellite's last OK is not shown as the current state.
# Usage: bash scripts/show-mtls.sh [-v]     (-v also prints every reason)
exec python3 "$( cd "$( dirname "${BASH_SOURCE[0]}" )" && pwd )/satctl.py" matrix "$@"
