#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# shellcheck disable=SC2016  # the single-quoted script expands in the VM
# lab-age: Debian's packaged age (age, age-keygen) for the lab tools on crash, instead of an
# unpinned upstream binary. The .deb comes from the lab VM's apt (`apt-get download`: the
# file is checked against the signed Release/Packages indices of Debian 13), its sha256 is
# checked again here against the Packages entry apt has, and it is unpacked into
# lab/vbox/build/tools/age-deb/ (usr/bin/age, usr/bin/age-keygen). Same binaries the host
# installs with `apt install age`. Re-run after a Debian point release changes the package.
# usage: lab/lab-age.sh
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
OUT=$HERE/vbox/build/tools/age-deb
die() { echo "lab-age: $*" >&2; exit 1; }
TMP=$(mktemp -d); trap 'rm -rf "$TMP"' EXIT
# in the VM: download into a scratch dir, print "VERSION SHA256 (from apt's index)", then the .deb base64
"$HERE/vbox-lab.sh" run bash -c 'set -euo pipefail
  d=$(mktemp -d); cd "$d"; chown _apt "$d" 2>/dev/null || true
  apt-get download -q age >/dev/null 2>&1 || { echo "apt-get download age failed" >&2; exit 1; }
  f=$(ls age_*.deb)
  v=$(dpkg-deb -f "$f" Version)
  want=$(apt-cache show "age=$v" | awk "/^SHA256: /{print \$2; exit}")
  echo "VH-AGE $v $want"
  base64 -w0 "$f"; echo
  rm -rf "$d"' > "$TMP/out" || die "fetching the package in the VM failed"
read -r tag ver want < <(head -n 1 "$TMP/out")
[[ $tag == VH-AGE && -n $ver && ${#want} -eq 64 ]] || die "unexpected answer from the VM: $(head -c 200 "$TMP/out")"
sed -n 2p "$TMP/out" | base64 -d > "$TMP/age.deb"
got=$(sha256sum < "$TMP/age.deb" | cut -d' ' -f1)
[[ $got == "$want" ]] || die "age_$ver.deb: sha256 $got, apt's index says $want"
rm -rf "$OUT.new"; mkdir -p "$OUT.new"
dpkg-deb -x "$TMP/age.deb" "$OUT.new"
for b in age age-keygen; do [[ -x $OUT.new/usr/bin/$b ]] || die "no usr/bin/$b in the package"; done
printf '%s %s\n' "$ver" "$want" > "$OUT.new/VERSION"
rm -rf "$OUT"; mv "$OUT.new" "$OUT"
echo "lab-age: age $ver (Debian, .deb sha256 $want) -> $OUT/usr/bin/{age,age-keygen}"
"$OUT/usr/bin/age" --version
