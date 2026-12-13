#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# install-yalt.sh: download a pinned YaLt release (formerly clusterwatch), verify its SHA-256,
# check it against the workstation config, and install /usr/local/bin/yalt with a deprecated
# /usr/local/bin/clusterwatch symlink alias.
#
# usage: tools/install-yalt.sh [--config FILE] [--binary FILE --sha256 HEX] [--no-install]
#   --config FILE   check against FILE instead of ~/.config/yalt/yalt.toml (falls back to
#                   ~/.config/clusterwatch/config.toml if present)
#   --binary FILE   verify and install a local YaLt binary instead of downloading from GitHub
#   --sha256 HEX    expected 64-hex SHA-256 for --binary (defaults to the pinned release hash)
#   --no-install    stop after the --check 10 gate (no sudo)
#
# Steps:
#   1. Fetch yalt-linux-x86_64 for pinned YALT_VERSION from github.com/tymrek/YaLt (or read
#      --binary) and verify sha256sum -c against the pinned YALT_SHA256 (SR-23: fail closed).
#   2. Check ~/.config/yalt/yalt.toml (or legacy ~/.config/clusterwatch/config.toml). An
#      existing config file is NEVER overwritten.
#      Note: copying an old clusterwatch config gives generic tabs (no [[tabs]]), and a sed on
#      ^title renames every tab — append the [[tabs]] from docs/profiles/vanityhost.toml and
#      change only the top-level title.
#   3. Run `yalt --config <FILE> --check 10`. Any FAIL stops here: nothing is installed.
#   4. sudo install -m 0755 ... /usr/local/bin/yalt.new, sudo mv -f to /usr/local/bin/yalt,
#      and keep /usr/local/bin/clusterwatch -> yalt as a deprecated symlink alias.
#
# Exit: 0 installed (or checked, with --no-install) · 1 failed · 2 usage.
set -euo pipefail

YALT_VERSION="0.2.0"
YALT_REPO="https://github.com/tymrek/YaLt"
# Pinned SHA-256 of yalt-linux-x86_64 from the v0.2.0 GitHub Release SHA256SUMS.
YALT_SHA256="0218a7140ab763520c69f0f3ee344e9f1424a71790df65ba05fafcbd1e0d1a34"

CONF=${XDG_CONFIG_HOME:-$HOME/.config}/yalt/yalt.toml
LEGACY_CONF=${XDG_CONFIG_HOME:-$HOME/.config}/clusterwatch/config.toml
CHECK_CONF=""
LOCAL_BIN=""
EXPECT_SHA256="$YALT_SHA256"
INSTALL=1

usage() { sed -n '3,/^# Exit/s/^# \{0,1\}//p' "$0"; }
die() { echo "install-yalt: $*" >&2; exit 1; }
say() { echo "install-yalt: $*"; }

while [[ $# -gt 0 ]]; do
  case $1 in
    --config) [[ $# -ge 2 ]] || { usage >&2; exit 2; }; CHECK_CONF=$2; shift 2 ;;
    --binary) [[ $# -ge 2 ]] || { usage >&2; exit 2; }; LOCAL_BIN=$2; shift 2 ;;
    --sha256) [[ $# -ge 2 ]] || { usage >&2; exit 2; }; EXPECT_SHA256=$2; shift 2 ;;
    --no-install) INSTALL=0; shift ;;
    -h|--help) usage; exit 0 ;;
    *) usage >&2; exit 2 ;;
  esac
done

[[ $(uname -s) == Linux && $(uname -m) == x86_64 ]] ||
  die "only Linux x86_64 release binaries are supported by this installer"
[[ $EXPECT_SHA256 =~ ^[0-9a-f]{64}$ ]] ||
  die "YALT_SHA256 is not a pinned 64-hex SHA-256 ($EXPECT_SHA256): pin it from the v${YALT_VERSION} release SHA256SUMS (or pass --binary FILE --sha256 HEX)"

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
BIN="$TMP/yalt"

# 1. fetch (or copy local binary) and verify sha256sum -c
if [[ -n $LOCAL_BIN ]]; then
  [[ -f $LOCAL_BIN ]] || die "no such binary: $LOCAL_BIN"
  cp "$LOCAL_BIN" "$BIN"
  say "verifying local binary $LOCAL_BIN"
else
  URL="${YALT_REPO}/releases/download/v${YALT_VERSION}/yalt-linux-x86_64"
  command -v curl >/dev/null || die "curl is required to download YaLt"
  say "downloading YaLt v${YALT_VERSION} from ${URL}"
  curl -fsSL --proto '=https' --tlsv1.2 -o "$BIN" "$URL" || die "download failed: $URL"
fi

printf '%s  %s\n' "$EXPECT_SHA256" "$BIN" > "$TMP/SHA256SUMS"
sha256sum -c --quiet "$TMP/SHA256SUMS" || die "SHA-256 verification failed for YaLt v${YALT_VERSION}"
chmod 0755 "$BIN"
say "SHA-256 verified ($EXPECT_SHA256)"

# 2. config path: never overwrite; support legacy clusterwatch fallback
if [[ -z $CHECK_CONF ]]; then
  if [[ -e $CONF ]]; then
    say "$CONF exists: kept as it is"
    CHECK_CONF=$CONF
  elif [[ -e $LEGACY_CONF ]]; then
    say "using legacy $LEGACY_CONF (deprecation note: move it to $CONF, append the [[tabs]] from YaLt's docs/profiles/vanityhost.toml, and change only the top-level title)"
    CHECK_CONF=$LEGACY_CONF
  else
    die "no $CONF (and no legacy $LEGACY_CONF): create $CONF from YaLt's docs/profiles/vanityhost.toml (change only the top-level title)"
  fi
fi

# 3. gate on yalt --check 10 before touching /usr/local/bin
say "checking YaLt: yalt --config $CHECK_CONF --check 10"
OUT="$TMP/check.out"
if "$BIN" --config "$CHECK_CONF" --check 10 > "$OUT" 2>&1; then
  grep '^SUMMARY' "$OUT" | sed 's/^SUMMARY\t/    /'
  say "check passed: no tab failed (QUIET = connected, nothing to show)"
else
  grep -E '^SUMMARY|^yalt' "$OUT" | sed 's/^SUMMARY\t/    /' >&2
  die "check failed: a tab couldn't connect or its viewer failed; not installing (docs/troubleshooting.md)"
fi

[[ $INSTALL -eq 1 ]] || { say "--no-install: stopping before sudo"; exit 0; }

# 4. atomic install + deprecated clusterwatch symlink alias
say "installing to /usr/local/bin/yalt (sudo)"
sudo install -m 0755 "$BIN" /usr/local/bin/yalt.new
sudo mv -f /usr/local/bin/yalt.new /usr/local/bin/yalt
sudo ln -sfn yalt /usr/local/bin/clusterwatch
say "installed YaLt v${YALT_VERSION} to /usr/local/bin/yalt"
say "NOTE: /usr/local/bin/clusterwatch is a deprecated symlink alias to yalt and will be removed in a future release; switch to 'yalt' and $CONF"
