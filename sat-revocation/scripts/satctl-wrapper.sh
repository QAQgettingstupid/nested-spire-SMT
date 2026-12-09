# Shared logic of the satctl / satctl_30 wrappers (sourced, not run directly).
#
#   satctl_run <deployment folder name> <expected profile> <command name> [satctl.py args...]
#
# - the deployment folder is <repo>/spire-tutorials/docker-compose/<folder>, where <repo>
#   is found from this file's real location (the wrappers are called through symlinks in
#   ~/.local/bin), so the repo does not have to be ~/spire
# - always that folder: an exported NESTED_DIR is ignored (a note on stderr when it
#   differs), COMPOSE_PROJECT_NAME is unset so the container prefix is the folder name
# - SATCTL_EXPECT_PROFILE / SATCTL_NAME let satctl.py warn when the folder is
#   deployed with another profile, and print hints with this command's own name
#   (e.g. "recover with: satctl_30 recover-leader")
# - then exec satctl.py with the arguments unchanged (its exit code is ours)
satctl_run() {
  local folder=$1 expect=$2 name=$3
  shift 3
  local here repo dir
  here=$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")
  repo=$(cd "$here/../.." && pwd)
  dir="$repo/spire-tutorials/docker-compose/$folder"
  if [ ! -d "$dir" ]; then
    echo "$dir not found: deploy it first (bash scripts/set-env.sh <profile> in that folder)" >&2
    exit 2
  fi
  if [ -n "${NESTED_DIR:-}" ] && [ "$(readlink -f "$NESTED_DIR" 2>/dev/null || echo "$NESTED_DIR")" != "$dir" ]; then
    echo "note: ignoring NESTED_DIR=$NESTED_DIR; $name always uses $dir" >&2
  fi
  unset COMPOSE_PROJECT_NAME
  export NESTED_DIR="$dir" SATCTL_EXPECT_PROFILE="$expect" SATCTL_NAME="$name"
  exec python3 "$here/satctl.py" "$@"
}
