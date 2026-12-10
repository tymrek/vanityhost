#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# lab-put.sh: copy a file from crash into the lab VM, root-owned, at DEST (binaries included:
# `vbox-lab.sh run` can't carry one, its stdin is sudo's password).
#
# usage: lab/lab-put.sh SRC DEST [MODE]      (MODE default 0644)
set -euo pipefail
HERE=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
cd "$(dirname -- "$HERE")"
[[ $# -ge 2 && $# -le 3 ]] || { sed -n '2,/^$/s/^# \{0,1\}//p' "$0" >&2; exit 2; }
SRC=$1 DEST=$2 MODE=${3:-0644}
[[ -f $SRC ]] || { echo "lab-put: $SRC not found" >&2; exit 1; }
read -r IP ADMIN < <(python3 -I -c '
import tomllib; c = tomllib.load(open("lab/lab.toml", "rb"))
print(c["uplink"]["host_ip"], c["host"]["admin_user"])')
TMP=.vh-put.$$
ssh -o BatchMode=yes -o UserKnownHostsFile="$HERE/vbox/build/known_hosts" "$ADMIN@$IP" "cat > ~/$TMP" < "$SRC"
"$HERE/vbox-lab.sh" run sh -c "install -D -o root -g root -m '$MODE' ~$ADMIN/$TMP '$DEST' && rm -f ~$ADMIN/$TMP"
