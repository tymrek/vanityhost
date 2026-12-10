#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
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
# the backup (11-backup): two age identities on crash (stand-ins for the YubiKey and the
# paper key) and a YubiKey-form recipient (lab/vbox/build/backup-yk-recipient.txt, no device:
# it only exercises the plugin path) -> the VM's recipients file; the pull key; the plugin
read -r BRCP BKEYS BPLUG < <(python3 -I -c '
import tomllib; c = tomllib.load(open("lab/lab.toml", "rb")); b = c.get("backup", {})
print(b.get("recipients_file", "-") if b.get("enabled") else "-", b.get("pull_authorized_keys_file", "-"), b.get("yubikey_plugin_file", "-"))')
if [[ $BRCP != - ]]; then
  AGEKEYGEN=$HERE/vbox/build/tools/age-deb/usr/bin/age-keygen
  [[ -x $AGEKEYGEN ]] || { echo "lab-secrets: $AGEKEYGEN missing (run lab/lab-age.sh: Debian's age from the VM's apt)" >&2; exit 1; }
  for n in yubikey paper; do
    f=$HERE/vbox/build/backup-$n.agekey
    [[ -f $f ]] || (umask 077; "$AGEKEYGEN" -o "$f" 2>/dev/null)
  done
  { for n in yubikey paper; do "$AGEKEYGEN" -y "$HERE/vbox/build/backup-$n.agekey"; done
    cat "$HERE/vbox/build/backup-yk-recipient.txt"; } > "$HERE/vbox/build/backup-recipients"
  BPKEY=$HERE/vbox/build/backup_ed25519
  [[ -f $BPKEY ]] || ssh-keygen -q -t ed25519 -N '' -C "vh-backup@lab" -f "$BPKEY"
  "$HERE/lab-put.sh" "$HERE/vbox/build/backup-recipients" "$BRCP" 0644 >/dev/null
  "$HERE/lab-put.sh" "$BPKEY.pub" "$BKEYS" 0644 >/dev/null
  "$HERE/lab-put.sh" "$HERE/vbox/build/tools/age-plugin-yubikey-0.5.1" "$BPLUG" 0755 >/dev/null
  echo "lab-secrets: backup recipients (3, public) -> VM:$BRCP; pull key $BPKEY.pub -> VM:$BKEYS; plugin -> VM:$BPLUG"
fi
