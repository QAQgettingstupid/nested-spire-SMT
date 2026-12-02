#!/usr/bin/env bash
# Make satctl (nested-spire, real time) and satctl_30 (nested-spire_30x, x30) work from
# any working directory. Run once on the VM (safe to run again):
#
#   bash ~/spire/sat-revocation/scripts/install-satctl.sh             install
#   bash ~/spire/sat-revocation/scripts/install-satctl.sh --uninstall  undo
#
# install:
#   1. ~/.local/bin/satctl and ~/.local/bin/satctl_30: symlinks to the wrappers in this
#      repo (symlinks, not copies, so a git pull takes effect at once)
#   2. ~/.local/bin on PATH: if it is not, one export line is added to ~/.bashrc (once)
#   3. old aliases (alias satctl=..., alias satctl_30=...) in ~/.bashrc would hide the
#      commands on PATH: they are commented out with the prefix below, after a backup
#      ~/.bashrc.bak-<date-time>; nothing else in ~/.bashrc is touched
# --uninstall: removes the two symlinks and restores the commented-out alias lines (the
#   PATH line stays: other programs may rely on ~/.local/bin)
set -euo pipefail

HERE=$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")
BIN="$HOME/.local/bin"
RC="$HOME/.bashrc"
TAG="# disabled by install-satctl.sh: "
PATH_NOTE="# added by sat-revocation/scripts/install-satctl.sh"
PATH_LINE='export PATH="$HOME/.local/bin:$PATH"'
ALIAS_RE='^[[:space:]]*alias[[:space:]]+satctl(_30)?='
CMDS=(satctl satctl_30)

backup_rc() {
  local b
  b="$RC.bak-$(date +%Y%m%d-%H%M%S)"
  cp -p "$RC" "$b"
  echo "backup: $b"
}

show_result() {
  echo
  echo "Open a new terminal, or run in this one:"
  echo "  unalias satctl 2>/dev/null; hash -r; source ~/.bashrc"
  echo
  echo "Commands now resolve to (new shells):"
  # a fresh shell without the old aliases: what a new terminal will find on PATH
  PATH="$BIN:$PATH" bash -c 'hash -r; for c in satctl satctl_30; do type "$c" 2>&1 || true; done' | sed 's/^/  /'
}

if [ "${1:-}" = "--uninstall" ]; then
  for c in "${CMDS[@]}"; do
    if [ -L "$BIN/$c" ]; then
      rm -f "$BIN/$c"
      echo "removed symlink: $BIN/$c"
    fi
  done
  if [ -f "$RC" ] && grep -q "^$TAG" "$RC"; then
    backup_rc
    grep -n "^$TAG" "$RC" | sed "s/^/restored line /; s/$TAG//"
    sed -i "s/^$TAG//" "$RC"
  fi
  echo "PATH line in $RC (if any) is kept."
  show_result
  exit 0
fi

# 1. symlinks (the wrappers must be executable: a checkout from Windows may lose the bit)
mkdir -p "$BIN"
for c in "${CMDS[@]}"; do
  [ -x "$HERE/$c" ] || { chmod +x "$HERE/$c"; echo "chmod +x $HERE/$c (not executable in this checkout)"; }
  ln -sfn "$HERE/$c" "$BIN/$c"
  echo "symlink: $BIN/$c -> $HERE/$c"
done

touch "$RC"
backed_up=0

# 2. PATH
case ":$PATH:" in
  *":$BIN:"*) echo "PATH already contains $BIN" ;;
  *)
    if grep -qxF "$PATH_LINE" "$RC"; then
      echo "$RC already adds $BIN to PATH (active in new terminals)"
    else
      backup_rc; backed_up=1
      printf '\n%s\n%s\n' "$PATH_NOTE" "$PATH_LINE" >> "$RC"
      echo "added to $RC: $PATH_LINE"
    fi
    ;;
esac

# 3. old aliases
if grep -Eq "$ALIAS_RE" "$RC"; then
  [ "$backed_up" = 1 ] || backup_rc
  grep -En "$ALIAS_RE" "$RC" | sed 's/^/commented out line /'
  sed -i -E "s/($ALIAS_RE)/$TAG\1/" "$RC"
else
  echo "no active satctl alias in $RC"
fi

show_result
