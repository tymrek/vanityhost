#!/usr/bin/env bash
# install-backup.sh: install vh-backup (components/backup), the backup PULLER, for the
# current user: on the operator's always-on home box (an arm64 board is fine) or a
# workstation. Nothing system-wide, no sudo.
#
# usage: /path/to/vanityhost/tools/install-backup.sh --name NAME [--at HH:MM] [--enable] [--yubikey]
#   --name NAME  one per cluster: config ~/.config/vh-backup/NAME.toml, units
#                vh-backup-NAME.service/.timer, state ~/.local/state/vh-backup/NAME.json
#   --at HH:MM   when the timer runs, UTC (default 04:00: after the host's 02:30 export)
#   --enable     also `systemctl --user enable --now` the timer (otherwise it prints how)
#   --yubikey    also install age-plugin-yubikey (pinned, this architecture) into
#                ~/.local/bin, for `vh-backup restore --secrets` with the YubiKey
#
# Installs:
#   ~/.local/bin/vh-backup                       (replaced on every run: the code)
#   ~/.local/lib/vh-backup/restic                the pinned restic for this architecture,
#                                                downloaded from GitHub, checked against the
#                                                pins in components/backup/config.example.toml
#   ~/.config/vh-backup/NAME.toml (0600)         only if missing: your settings are never touched
#   ~/.config/systemd/user/vh-backup-NAME.service and .timer (Persistent=true)
# A headless box: `sudo loginctl enable-linger $USER` once, or user timers only run while
# you are logged in (install.md#backup).
# Exit: 0 installed · 1 failed (nothing half-installed: a download that doesn't match its
# pin is never installed) · 2 usage.
set -euo pipefail
ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
NAME="" AT=04:00 ENABLE=0 YUBIKEY=0
RESTIC_VERSION=0.19.1
# sha256 of the release downloads (the binaries' own sha256s are in config.example.toml)
declare -A RESTIC_BZ2=(
  [x86_64]=f415415624dcc452f2a02b8c33641791a8c6d6d3b65bbb3543fcf9a25151585c
  [aarch64]=a5f64aaab53d51e311fa3829124c5b703f2d14cf187d8640b6be3b2b49376465
)
declare -A RESTIC_ARCH=([x86_64]=amd64 [aarch64]=arm64)
YK_VERSION=0.6.0
declare -A YK_TGZ=(
  [x86_64]=dfe9977e0f66933860b744f1ba5b486fa25bb169805a9cfd00897164e5673656
  [aarch64]=893d6faac66113ece23fc6e491baf3b74d72eb7cd8dc0e98493e800570d7bd28
)
declare -A YK_ARCH=([x86_64]=x86_64 [aarch64]=arm64)

usage() { sed -n '2,/^# Exit/s/^# \{0,1\}//p' "$0" >&2; exit 2; }
while [[ $# -gt 0 ]]; do
  case $1 in
    --name) [[ $# -ge 2 && $2 =~ ^[a-z0-9][a-z0-9-]*$ ]] || usage; NAME=$2; shift 2 ;;
    --at) [[ $# -ge 2 && $2 =~ ^([01][0-9]|2[0-3]):[0-5][0-9]$ ]] || usage; AT=$2; shift 2 ;;
    --enable) ENABLE=1; shift ;;
    --yubikey) YUBIKEY=1; shift ;;
    -h|--help) sed -n '2,/^# Exit/s/^# \{0,1\}//p' "$0"; exit 0 ;;
    *) usage ;;
  esac
done
[[ -n $NAME ]] || usage
[[ $EUID -ne 0 ]] || { echo "install-backup: run as yourself, not root" >&2; exit 1; }
die() { echo "install-backup: $*" >&2; exit 1; }
ARCH=$(uname -m)
[[ -n ${RESTIC_BZ2[$ARCH]:-} ]] || die "no pinned restic for architecture $ARCH (pinned: ${!RESTIC_BZ2[*]})"
for c in rsync bunzip2 curl sha256sum python3; do command -v "$c" >/dev/null || die "$c is missing (Debian: apt install rsync bzip2 curl python3)"; done
EXAMPLE=$ROOT/components/backup/config.example.toml
WANT_BIN=$(python3 -I -c 'import sys,tomllib; print(tomllib.load(open(sys.argv[1],"rb"))["restic_sha256"][sys.argv[2]])' "$EXAMPLE" "$ARCH")

BIN=$HOME/.local/bin/vh-backup
LIB=$HOME/.local/lib/vh-backup
CONFDIR=$HOME/.config/vh-backup
CONF=$CONFDIR/$NAME.toml
UNIT=vh-backup-$NAME
UDIR=$HOME/.config/systemd/user
TMP=$(mktemp -d); trap 'rm -rf "$TMP"' EXIT

# fetch URL SHA256 OUT: download, refuse unless it matches the pin
fetch() {
  curl -fsSL --max-time 300 -o "$3" "$1" || die "download failed: $1"
  local have; have=$(sha256sum < "$3" | cut -d' ' -f1)
  [[ $have == "$2" ]] || die "$1: sha256 $have, not the pinned $2: refusing"
}

install -d -m 0755 "$HOME/.local/bin" "$UDIR"
install -d -m 0700 "$LIB" "$CONFDIR"
install -m 0755 "$ROOT/components/backup/vh-backup" "$BIN"
echo "install-backup: $BIN ($(sed -n 's/^VERSION = "\(.*\)"/\1/p' "$BIN"))"

if [[ -x $LIB/restic && $(sha256sum < "$LIB/restic" | cut -d' ' -f1) == "$WANT_BIN" ]]; then
  echo "install-backup: $LIB/restic is the pinned restic $RESTIC_VERSION ($ARCH)"
else
  f=restic_${RESTIC_VERSION}_linux_${RESTIC_ARCH[$ARCH]}.bz2
  fetch "https://github.com/restic/restic/releases/download/v$RESTIC_VERSION/$f" "${RESTIC_BZ2[$ARCH]}" "$TMP/$f"
  bunzip2 -c "$TMP/$f" > "$TMP/restic"
  [[ $(sha256sum < "$TMP/restic" | cut -d' ' -f1) == "$WANT_BIN" ]] || die "the unpacked restic doesn't match its pin"
  install -m 0755 "$TMP/restic" "$LIB/restic"
  echo "install-backup: $LIB/restic: restic $RESTIC_VERSION ($ARCH), sha256 checked"
fi

if [[ $YUBIKEY -eq 1 ]]; then
  f=age-plugin-yubikey-v$YK_VERSION-${YK_ARCH[$ARCH]}-linux.tar.gz
  fetch "https://github.com/str4d/age-plugin-yubikey/releases/download/v$YK_VERSION/$f" "${YK_TGZ[$ARCH]}" "$TMP/$f"
  tar -C "$TMP" -xzf "$TMP/$f" age-plugin-yubikey/age-plugin-yubikey
  install -m 0755 "$TMP/age-plugin-yubikey/age-plugin-yubikey" "$HOME/.local/bin/age-plugin-yubikey"
  echo "install-backup: ~/.local/bin/age-plugin-yubikey $YK_VERSION ($ARCH), sha256 checked; it needs pcscd (Debian: apt install pcscd age)"
fi

if [[ -e $CONF ]]; then
  echo "install-backup: $CONF exists: left as it is"
else
  (umask 077; sed "s|<name>|$NAME|g; s|^title = \"cluster\"|title = \"$NAME\"|" "$EXAMPLE" > "$CONF")
  echo "install-backup: $CONF created: set remote, the password, copy_to; then: $BIN --config $CONF init"
fi
cat > "$UDIR/$UNIT.service" <<EOF
[Unit]
Description=vh-backup ($NAME): pull the host's export, store it in restic
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
ExecStart=$BIN --config $CONF run
Nice=10
EOF
cat > "$UDIR/$UNIT.timer" <<EOF
[Unit]
Description=vh-backup ($NAME) daily at $AT UTC

[Timer]
OnCalendar=*-*-* $AT:00 UTC
Persistent=true
RandomizedDelaySec=10min

[Install]
WantedBy=timers.target
EOF
echo "install-backup: $UDIR/$UNIT.service and .timer ($AT UTC)"
if [[ $ENABLE -eq 1 ]]; then
  systemctl --user daemon-reload
  systemctl --user enable --now "$UNIT.timer"
  echo "install-backup: $UNIT.timer enabled"
else
  echo "install-backup: first: $BIN --config $CONF init && $BIN --config $CONF run"
  echo "install-backup: then:  systemctl --user daemon-reload && systemctl --user enable --now $UNIT.timer"
fi
