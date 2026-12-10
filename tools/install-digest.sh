#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# install-digest.sh: install vh-digest (components/digest) for the current user on the
# operator's workstation. Nothing system-wide, no sudo.
#
# usage: /path/to/vanityhost/tools/install-digest.sh [--name NAME] [--at HH:MM] [--enable]
#   --name NAME  one digest per cluster: config ~/.config/vh-digest/NAME.toml, units
#                vh-digest-NAME.service/.timer (default NAME: config -> config.toml, vh-digest.*)
#   --at HH:MM   when the timer runs, UTC (default 06:30)
#   --enable     also `systemctl --user enable --now` the timer (otherwise it prints how)
#
# Installs:
#   ~/.local/bin/vh-digest                       (replaced on every run: the code)
#   ~/.config/vh-digest/<NAME>.toml (0600)       only if missing: your settings are never touched
#   ~/.config/systemd/user/vh-digest[-NAME].service and .timer (Persistent=true: a missed run
#                                                happens at the next boot)
# The digest's provider defaults to "none" (no language model); see the config's [llm].
# Exit: 0 installed · 1 failed · 2 usage.
set -euo pipefail
ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
NAME="" AT=06:30 ENABLE=0
usage() { sed -n '2,/^# Exit/s/^# \{0,1\}//p' "$0" >&2; exit 2; }
while [[ $# -gt 0 ]]; do
  case $1 in
    --name) [[ $# -ge 2 && $2 =~ ^[a-z0-9][a-z0-9-]*$ ]] || usage; NAME=$2; shift 2 ;;
    --at) [[ $# -ge 2 && $2 =~ ^[0-2][0-9]:[0-5][0-9]$ ]] || usage; AT=$2; shift 2 ;;
    --enable) ENABLE=1; shift ;;
    -h|--help) sed -n '2,/^# Exit/s/^# \{0,1\}//p' "$0"; exit 0 ;;
    *) usage ;;
  esac
done
[[ $EUID -ne 0 ]] || { echo "install-digest: run as yourself, not root" >&2; exit 1; }
BIN=$HOME/.local/bin/vh-digest
CONFDIR=$HOME/.config/vh-digest
CONF=$CONFDIR/${NAME:-config}.toml
UNIT=vh-digest${NAME:+-$NAME}
UDIR=$HOME/.config/systemd/user

install -d -m 0755 "$HOME/.local/bin" "$UDIR"
install -d -m 0700 "$CONFDIR"
install -m 0755 "$ROOT/components/digest/vh-digest" "$BIN"
echo "install-digest: $BIN ($(sed -n 's/^VERSION = "\(.*\)"/\1/p' "$BIN"))"
if [[ -e $CONF ]]; then
  echo "install-digest: $CONF exists: left as it is"
else
  (umask 077; cp "$ROOT/components/digest/config.example.toml" "$CONF")
  echo "install-digest: $CONF created from the example: set remote, ssh_key, webhook_file"
fi
cat > "$UDIR/$UNIT.service" <<EOF
[Unit]
Description=vh-digest${NAME:+ ($NAME)}: the nightly cluster digest
After=network-online.target

[Service]
Type=oneshot
ExecStart=$BIN --config $CONF
EOF
cat > "$UDIR/$UNIT.timer" <<EOF
[Unit]
Description=vh-digest${NAME:+ ($NAME)} daily at $AT UTC

[Timer]
OnCalendar=*-*-* $AT:00 UTC
Persistent=true
RandomizedDelaySec=5min

[Install]
WantedBy=timers.target
EOF
echo "install-digest: $UDIR/$UNIT.service and .timer ($AT UTC)"
if [[ $ENABLE -eq 1 ]]; then
  systemctl --user daemon-reload
  systemctl --user enable --now "$UNIT.timer"
  echo "install-digest: $UNIT.timer enabled"
else
  echo "install-digest: try it:   $BIN --config $CONF --dry-run"
  echo "install-digest: then:     systemctl --user daemon-reload && systemctl --user enable --now $UNIT.timer"
fi
