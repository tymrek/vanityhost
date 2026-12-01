#!/usr/bin/env bash
# lab-secrets.sh: create the lab VM's lab-only secrets (lab/lab-secrets.py) if absent.
# Never prints them. Paths come from lab/lab.toml [secrets].
set -euo pipefail
HERE=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
cd "$(dirname -- "$HERE")"
read -r ZNC_SECRET ZNC_PORT < <(python3 -I -c '
import tomllib; c = tomllib.load(open("lab/lab.toml", "rb"))
print(c["secrets"]["znc_config_file"], c["roles"]["znc"]["port"])')
# the generator goes as an argument: `run` feeds sudo's password on stdin
"$HERE/vbox-lab.sh" run python3 -I -c "$(cat "$HERE/lab-secrets.py")" "$ZNC_SECRET" "$ZNC_PORT"
echo "lab-secrets: present in the VM (not printed)"
