#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# lab-defcon.sh: put the defcon binary built on crash (components/defcon; tools/build-defcon.sh)
# into the lab VM at [defcon].binary_file (lab/lab.toml). 08-defcon then checks its sha256
# against [defcon].binary_sha256.
#
# usage: lab/lab-defcon.sh [BINARY]      (default components/defcon/target/release/defcon)
set -euo pipefail
HERE=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
cd "$(dirname -- "$HERE")"
SRC=${1:-$(dirname -- "$HERE")/components/defcon/target/release/defcon}
[[ -x $SRC ]] || { echo "lab-defcon: $SRC not found (tools/build-defcon.sh)" >&2; exit 1; }
read -r IP ADMIN DEST WANT < <(python3 -I -c '
import tomllib; c = tomllib.load(open("lab/lab.toml", "rb"))
print(c["uplink"]["host_ip"], c["host"]["admin_user"], c["defcon"]["binary_file"], c["defcon"].get("binary_sha256") or "-")')
HAVE=$(sha256sum < "$SRC" | cut -d' ' -f1)
[[ $HAVE == "$WANT" ]] || echo "lab-defcon: note: $SRC sha256 $HAVE != [defcon].binary_sha256 $WANT (08 will refuse it)" >&2
ssh -o BatchMode=yes -o UserKnownHostsFile="$HERE/vbox/build/known_hosts" "$ADMIN@$IP" 'cat > ~/.vh-defcon' < "$SRC"
"$HERE/vbox-lab.sh" run sh -c "install -D -m 0755 -o root -g root /home/$ADMIN/.vh-defcon '$DEST' && rm -f /home/$ADMIN/.vh-defcon"
echo "lab-defcon: $SRC -> VM:$DEST (sha256 $HAVE)"
