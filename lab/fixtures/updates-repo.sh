#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# updates-repo.sh: local Debian repositories for lab/test-container-updates.sh (run as root on
# the lab host). Unsigned, used with [trusted=yes]; their Release files carry the labels
# unattended-upgrades and vh-ct-update select on:
#   /srv/t-sec      Origin: Debian, Label: Debian-Security, Codename: trixie-security
#   /srv/t-nonsec   Origin: Debian, Label: Debian,          Codename: trixie-updates
# Packages (Architecture: all, built here):
#   vh-lab-sec     ships /usr/lib/vh-lab/libvhlab.so.1 (a copy of libz: a real shared library
#                  a test service maps, for needrestart) and /usr/lib/vh-lab/version
#   vh-lab-nonsec  a version file only
# usage: updates-repo.sh build              all versions into /root/t-upd/pkgs
#        updates-repo.sh publish REPO DEB...  REPO = sec | nonsec: its Packages and Release
#                                           from exactly these .debs (pool copied)
set -euo pipefail
W=/root/t-upd
ARCH=$(dpkg --print-architecture)

mk() { # NAME VERSION
  local name=$1 ver=$2 d=$W/build/$1-$2
  rm -rf "$d"; mkdir -p "$d/DEBIAN" "$d/usr/lib/vh-lab"
  printf 'Package: %s\nVersion: %s\nArchitecture: all\nMaintainer: lab <lab@example.invalid>\nSection: misc\nPriority: optional\nDescription: lab test package\n' \
    "$name" "$ver" > "$d/DEBIAN/control"
  echo "$ver" > "$d/usr/lib/vh-lab/$name.version"
  if [[ $name == vh-lab-sec ]]; then
    cp "$(readlink -f "$(find /usr/lib -maxdepth 2 -name libz.so.1 -print -quit)")" "$d/usr/lib/vh-lab/libvhlab.so.1"
  fi
  dpkg-deb -Zxz --root-owner-group -b "$d" "$W/pkgs/${name}_${ver}_all.deb" > /dev/null
}

publish() { # REPO DEB...
  local repo=$1 dir label code; shift
  case $repo in
    sec) dir=/srv/t-sec label=Debian-Security code=trixie-security ;;
    nonsec) dir=/srv/t-nonsec label=Debian code=trixie-updates ;;
    *) echo "updates-repo: repo sec|nonsec" >&2; exit 2 ;;
  esac
  rm -rf "$dir"; mkdir -p "$dir/pool" "$dir/dists/$code/main/binary-$ARCH"
  local p=$dir/dists/$code/main/binary-$ARCH/Packages deb
  : > "$p"
  for deb in "$@"; do
    cp "$deb" "$dir/pool/"
    { dpkg-deb -f "$deb"
      echo "Filename: pool/$(basename "$deb")"
      echo "Size: $(stat -c %s "$deb")"
      echo "SHA256: $(sha256sum < "$deb" | cut -d' ' -f1)"
      echo; } >> "$p"
  done
  { echo "Origin: Debian"; echo "Label: $label"; echo "Suite: $code"; echo "Codename: $code"
    echo "Architectures: $ARCH all"; echo "Components: main"; echo "Date: $(date -Ru)"
    echo "SHA256:"; echo " $(sha256sum < "$p" | cut -d' ' -f1) $(stat -c %s "$p") main/binary-$ARCH/Packages"; } > "$dir/dists/$code/Release"
}

case ${1:-} in
  build)
    rm -rf "$W"; mkdir -p "$W/pkgs"
    for v in 1.0-1 1.0-1+deb13u1 1.0-1+deb13u2; do mk vh-lab-sec "$v"; done
    for v in 1.0-1 2.0-1; do mk vh-lab-nonsec "$v"; done ;;
  publish) shift; publish "$@" ;;
  *) sed -n '2,/^set -euo/p' "$0" | sed '$d; s/^# \{0,1\}//' >&2; exit 2 ;;
esac
