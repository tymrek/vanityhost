#!/usr/bin/env bash
# lab-secrets.sh: create the lab VM's lab-only secrets (lab/lab-secrets.py) if absent, and
# the viewer user's key and the digest's pull key (generated on crash, public halves put in the VM).
# Never prints them. Paths come from lab/lab.toml [secrets].
set -euo pipefail
HERE=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
cd "$(dirname -- "$HERE")"
read -r ZNC_SECRET ZNC_PORT < <(python3 -I -c '
import tomllib; c = tomllib.load(open("lab/lab.toml", "rb"))
print(c["secrets"]["znc_config_file"], c["roles"]["znc"]["port"])')
# the generator goes as an argument: `run` feeds sudo's password on stdin
"$HERE/vbox-lab.sh" run python3 -I -c "$(cat "$HERE/lab-secrets.py")" "$ZNC_SECRET" "$ZNC_PORT"
# the viewer user's key: generated on crash (lab/vbox/build, git-ignored), its public half
# placed in the VM at [viewers].authorized_keys_file for 09-viewers
KEY=$HERE/vbox/build/viewer_ed25519
[[ -f $KEY ]] || ssh-keygen -q -t ed25519 -N '' -C "clusterwatch@lab" -f "$KEY"
read -r IP ADMIN VKEYS < <(python3 -I -c '
import tomllib; c = tomllib.load(open("lab/lab.toml", "rb"))
print(c["uplink"]["host_ip"], c["host"]["admin_user"], c["viewers"]["authorized_keys_file"])')
ssh -o BatchMode=yes -o UserKnownHostsFile="$HERE/vbox/build/known_hosts" "$ADMIN@$IP" 'cat > ~/.vh-viewer.pub' < "$KEY.pub"
"$HERE/vbox-lab.sh" run sh -c "install -D -m 0644 -o root -g root /home/$ADMIN/.vh-viewer.pub '$VKEYS' && rm -f /home/$ADMIN/.vh-viewer.pub"
echo "lab-secrets: present in the VM (not printed); viewer key $KEY.pub -> VM:$VKEYS"
# the digest's pull key (08-defcon pull access): generated on crash, its public half placed
# in the VM at [defcon].pull_authorized_keys_file when the config sets one
PKEY=$HERE/vbox/build/pull_ed25519
[[ -f $PKEY ]] || ssh-keygen -q -t ed25519 -N '' -C "vh-digest@lab" -f "$PKEY"
PKEYS=$(python3 -I -c '
import tomllib; c = tomllib.load(open("lab/lab.toml", "rb"))
print(c.get("defcon", {}).get("pull_authorized_keys_file", ""))')
if [[ -n $PKEYS ]]; then
  ssh -o BatchMode=yes -o UserKnownHostsFile="$HERE/vbox/build/known_hosts" "$ADMIN@$IP" 'cat > ~/.vh-pull.pub' < "$PKEY.pub"
  "$HERE/vbox-lab.sh" run sh -c "install -D -m 0644 -o root -g root /home/$ADMIN/.vh-pull.pub '$PKEYS' && rm -f /home/$ADMIN/.vh-pull.pub"
  echo "lab-secrets: pull key $PKEY.pub -> VM:$PKEYS"
fi
