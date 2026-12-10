#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# install-clusterwatch.sh: build clusterwatch from components/clusterwatch and install it on
# the workstation (crash).
#
# usage: tools/install-clusterwatch.sh [--config FILE] [--no-install]
#   --config FILE   check against FILE instead of ~/.config/clusterwatch/config.toml (and
#                   don't copy anything there): e.g. the lab's config
#   --no-install    stop after the check (no sudo)
#
# Steps:
#   1. cargo build --release in components/clusterwatch (the source of truth; ~/Rust/clusterwatch
#      is never read or changed).
#   2. ~/.config/clusterwatch/config.toml: if it doesn't exist yet, a copy of the git-ignored
#      components/clusterwatch/clusterwatch.toml (0600). An existing file is NEVER overwritten.
#   3. The new build runs `clusterwatch --check 10` with that config (it connects to the
#      host the config names and runs the read-only viewers there). Each tab is OK (lines),
#      QUIET (connected, nothing to show: fine) or FAIL (no connection, or the viewer
#      failed). Any FAIL stops here: nothing is installed.
#   4. sudo install -m 0755 … /usr/local/bin/clusterwatch.new, then sudo mv over
#      /usr/local/bin/clusterwatch (a running clusterwatch keeps its old binary: restart it).
#
# Exit: 0 installed (or checked, with --no-install) · 1 failed · 2 usage.
set -euo pipefail
ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
SRC=$ROOT/components/clusterwatch
CONF=${XDG_CONFIG_HOME:-$HOME/.config}/clusterwatch/config.toml
CHECK_CONF=""
INSTALL=1
while [[ $# -gt 0 ]]; do
  case $1 in
    --config) [[ $# -ge 2 ]] || { sed -n '2,/^# Exit/s/^# \{0,1\}//p' "$0" >&2; exit 2; }; CHECK_CONF=$2; shift 2 ;;
    --no-install) INSTALL=0; shift ;;
    -h|--help) sed -n '2,/^# Exit/s/^# \{0,1\}//p' "$0"; exit 0 ;;
    *) sed -n '2,/^# Exit/s/^# \{0,1\}//p' "$0" >&2; exit 2 ;;
  esac
done
die() { echo "install-clusterwatch: $*" >&2; exit 1; }
say() { echo "install-clusterwatch: $*"; }

[[ -f $SRC/Cargo.toml ]] || die "no $SRC/Cargo.toml"
VERSION=$(sed -n 's/^version *= *"\(.*\)"/\1/p' "$SRC/Cargo.toml" | head -n 1)

# 1. build
say "building clusterwatch $VERSION from $SRC"
(cd "$SRC" && cargo build --release --locked --quiet) || die "cargo build failed"   # --locked: SR-23
BIN=$SRC/target/release/clusterwatch

# 2. the config: copied once, never overwritten
if [[ -z $CHECK_CONF ]]; then
  if [[ -e $CONF ]]; then
    say "$CONF exists: kept as it is"
  else
    [[ -f $SRC/clusterwatch.toml ]] ||
      die "no $CONF and no $SRC/clusterwatch.toml to copy: create it from clusterwatch.example.toml"
    install -d -m 0700 "$(dirname "$CONF")"
    install -m 0600 "$SRC/clusterwatch.toml" "$CONF"
    say "$CONF created from $SRC/clusterwatch.toml"
  fi
  CHECK_CONF=$CONF
fi

# 3. the new build must work with that config before it is installed
say "checking the build: clusterwatch --config $CHECK_CONF --check 10"
OUT=$(mktemp); trap 'rm -f "$OUT"' EXIT
if "$BIN" --config "$CHECK_CONF" --check 10 > "$OUT" 2>&1; then
  grep '^SUMMARY' "$OUT" | sed 's/^SUMMARY\t/    /'
  say "check passed: no tab failed (QUIET = connected, nothing to show)"
else
  grep -E '^SUMMARY|^clusterwatch' "$OUT" | sed 's/^SUMMARY\t/    /' >&2
  die "check failed: a tab couldn't connect or its viewer failed; not installing (docs/troubleshooting.md)"
fi

[[ $INSTALL -eq 1 ]] || { say "--no-install: stopping before sudo"; exit 0; }

# 4. install: .new, then mv (a running binary can't be overwritten in place)
say "installing to /usr/local/bin/clusterwatch (sudo)"
sudo install -m 0755 "$BIN" /usr/local/bin/clusterwatch.new
sudo mv -f /usr/local/bin/clusterwatch.new /usr/local/bin/clusterwatch
say "installed clusterwatch $VERSION; restart clusterwatch to use it"
