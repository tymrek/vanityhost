#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# build-tarssh.sh [TAG]: the tarpit role's pinned tarssh, from a fresh clone of the operator's fork
# (never ~/Rust/tarssh: that tree is frozen). Clones TAG (default below) into build/tarssh-TAG,
# checks the tag is the commit we pin, builds --release --locked with the source path remapped
# (the sha256 doesn't depend on where the clone sits), and prints the sha256 for
# roles/tarpit/manifest.toml and the 2026-12-1x-tarpit fix set. Changes nothing else.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
TAG=${1:-v0.7.6-vh.1}
# the fork's URL is the operator's: TARSSH_URL, or [build].tarssh_url in the git-ignored private.toml
URL=${TARSSH_URL:-$(python3 -I -c 'import sys,tomllib; print(tomllib.load(open(sys.argv[1],"rb")).get("build",{}).get("tarssh_url",""))' "$ROOT/private.toml" 2>/dev/null || true)}
declare -A COMMIT=([v0.7.6-vh.1]=d7e8fffa2b03346380a1380a38708bb42210461e)
die() { echo "build-tarssh: $*" >&2; exit 1; }
[[ -n $URL ]] || die "no fork URL: set TARSSH_URL or [build].tarssh_url in private.toml"
[[ -n ${COMMIT[$TAG]:-} ]] || die "no pinned commit for $TAG: add it to COMMIT after reviewing the tag"
D=$ROOT/build/tarssh-$TAG
rm -rf "$D"
git clone -q --depth 1 --branch "$TAG" "$URL" "$D" 2>/dev/null || die "clone of $TAG failed"
got=$(git -C "$D" rev-parse HEAD)
[[ $got == "${COMMIT[$TAG]}" ]] || die "$TAG is $got, not ${COMMIT[$TAG]}: the tag moved, refusing"
(cd "$D" && RUSTFLAGS="--remap-path-prefix=$D=/build/tarssh --remap-path-prefix=$HOME/.cargo=/cargo" \
  CARGO_TARGET_DIR=$D/target cargo build --release --locked --quiet) || die "cargo build failed"
install -m 0755 "$D/target/release/tarssh" "$ROOT/build/tarssh-$TAG.bin"
echo "tarssh $TAG ($got): build/tarssh-$TAG.bin"
sha256sum "$ROOT/build/tarssh-$TAG.bin" | cut -d' ' -f1
