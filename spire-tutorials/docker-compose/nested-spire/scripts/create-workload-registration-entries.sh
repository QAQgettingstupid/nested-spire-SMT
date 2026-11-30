#!/bin/bash

set -e

PARENT_DIR="$(dirname "$( cd "$( dirname "${BASH_SOURCE[0]}" )" && pwd )")"

norm=$(tput sgr0) || true
green=$(tput setaf 2) || true
red=$(tput setaf 1) || true
bold=$(tput bold) || true

timestamp() {
    date -u "+[%Y-%m-%dT%H:%M:%SZ]"
}

log() {
    echo "${bold}$(timestamp) $*${norm}"
}

fingerprint() {
	# calculate the SHA1 digest of the DER bytes of the certificate using the
	# "coreutils" output format (`-r`) to provide uniform output from
	# `openssl sha1` on macOS and linux.
	openssl x509 -in "$1" -outform DER | openssl sha1 -r | awk '{print $1}'
}

check-entry-is-propagated() {
  # Check at most 30 times that the agent has successfully synced down the workload entry.
  # Wait one second between checks.
  log "Checking registration entry is propagated..."
  for ((i=1;i<=30;i++)); do
      if docker compose -f "${PARENT_DIR}"/docker-compose.yaml logs $1 | grep -qe "$2"; then
          log "${green}Entry is propagated.${nn}"
          return 0
      fi
      sleep 1
  done

  log "${red}timed out waiting for the entry to be progagated to the agent${red}"
  exit 1
}


# Workload X509-SVID lifetime in seconds, from the profile (real 900 = 15 min,
# x30 30 s): passed by set-env.sh <profile>; when this script runs on its own,
# taken from the .env of the running deployment. No default: the wrong
# lifetime must not be used silently.
if [ -z "${WORKLOAD_SVID_TTL:-}" ] && [ -f "${PARENT_DIR}/.env" ]; then
  WORKLOAD_SVID_TTL="$(sed -n 's/^WORKLOAD_SVID_TTL=//p' "${PARENT_DIR}/.env" | tail -1)"
fi
if [ -z "${WORKLOAD_SVID_TTL:-}" ]; then
  echo "${red}WORKLOAD_SVID_TTL is not set and ${PARENT_DIR}/.env has none: run scripts/set-env.sh <profile>${norm}" >&2
  exit 1
fi
log "workload X509-SVID TTL ${WORKLOAD_SVID_TTL}s"

# Workload for nestedA deployment (7 agents)
for n in 1 2 3 4 5 6 7; do
  log "creating nestedA workload registration entry for agent$n..."
  docker compose -f "${PARENT_DIR}"/docker-compose.yaml exec -T nestedA-server \
      /opt/spire/bin/spire-server entry create \
      -parentID "spiffe://example.org/spire/agent/x509pop/$(fingerprint "${PARENT_DIR}"/nestedA/agent$n/agent.crt.pem)" \
      -spiffeID "spiffe://example.org/nestedA/agent$n/workload" \
      -selector "unix:uid:1001" \
      -x509SVIDTTL "${WORKLOAD_SVID_TTL}"

  check-entry-is-propagated nestedA-agent$n spiffe://example.org/nestedA/agent$n/workload
done
