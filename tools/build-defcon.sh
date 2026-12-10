#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# build-defcon.sh: build defcon from its git repo and pin the result.
#
# usage: tools/build-defcon.sh [--src DIR] [--fixset DIR] [--tarballs DIR]
#   --src DIR       defcon's source in a git work tree (default components/defcon, the source
#                   of truth; any git repository or a subdirectory of one works)
#   --fixset DIR    also copy the binary, its .sha256 and the source tarball into DIR/files
#                   (a production fix set; replaces files named defcon-<version>*)
#   --tarballs DIR  where the source tarball is kept (default ~/cluster_docs/defcon)
#
# Steps: refuses uncommitted changes under DIR (a pinned binary must come from a commit); cargo test
# --release --locked; cargo build --release --locked; then
#   - private.toml: [defcon].binary_sha256 = the new binary's sha256 (only that line, in
#     place); warns if [defcon].binary_file isn't named defcon-<version>
#   - lab/lab.toml regenerated (lab/mkconfig.py), so the lab pins the same binary
#   - <tarballs>/defcon-<version>.tar.gz from `git archive` of DIR at HEAD
# Prints the version, the commit and the sha256. The binary itself stays in
# <src>/target/release/defcon; lab/lab-defcon.sh puts it in the lab VM.
#
# Exit: 0 built and pinned · 1 failed · 2 usage.
set -euo pipefail
ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
SRC=$ROOT/components/defcon
FIXSET=""
TARBALLS=$HOME/cluster_docs/defcon
while [[ $# -gt 0 ]]; do
  case $1 in
    --src) SRC=$2; shift 2 ;;
    --fixset) FIXSET=$2; shift 2 ;;
    --tarballs) TARBALLS=$2; shift 2 ;;
    -h|--help) sed -n '2,/^# Exit/s/^# \{0,1\}//p' "$0"; exit 0 ;;
    *) sed -n '2,/^# Exit/s/^# \{0,1\}//p' "$0" >&2; exit 2 ;;
  esac
done
die() { echo "build-defcon: $*" >&2; exit 1; }

git -C "$SRC" rev-parse --git-dir >/dev/null 2>&1 || die "$SRC is not in a git work tree"
PREFIX=$(git -C "$SRC" rev-parse --show-prefix)          # "" at a repository's top, else e.g. components/defcon/
[[ -z $(git -C "$SRC" status --porcelain -- .) ]] || die "$SRC has uncommitted changes: commit them first (a pinned binary must come from a commit)"
VERSION=$(sed -n 's/^version *= *"\(.*\)"/\1/p' "$SRC/Cargo.toml" | head -n 1)
COMMIT=$(git -C "$SRC" log -1 --format=%h -- .)
[[ -n $VERSION ]] || die "no version in $SRC/Cargo.toml"

# --locked (SR-23): build exactly Cargo.lock, never a silently updated one
out=$(cd "$SRC" && cargo test --release --locked --quiet 2>&1) || { printf '%s\n' "$out" | tail -n 20 >&2; die "cargo test failed"; }
grep -E '^test result: ok' <<<"$out" || die "cargo test printed no passing result"
(cd "$SRC" && cargo build --release --locked --quiet) || die "cargo build failed"
BIN=$SRC/target/release/defcon
SHA=$(sha256sum < "$BIN" | cut -d' ' -f1)

# private.toml: [defcon].binary_sha256, in place
python3 -I - "$ROOT/private.toml" "$SHA" "$VERSION" <<'PY'
import re, sys, tomllib
p, sha, ver = sys.argv[1:4]
text = open(p).read()
lines = text.split("\n"); table = None; hit = []
for i, l in enumerate(lines):
    s = l.strip()
    if s.startswith("[") and not s.startswith("[["):
        table = s.split("]")[0].lstrip("[").strip()
    elif table == "defcon" and re.match(r"binary_sha256\s*=", s):
        hit.append(i)
if len(hit) != 1:
    sys.exit(f"build-defcon: [defcon].binary_sha256 found {len(hit)} times in {p}, expected once")
i = hit[0]
old = re.search(r'"([^"]*)"', lines[i]).group(1)
lines[i] = re.sub(r'"[^"]*"', f'"{sha}"', lines[i], count=1)
new = "\n".join(lines)
c = tomllib.loads(new)
assert c["defcon"]["binary_sha256"] == sha
if not c["defcon"].get("binary_file", "").endswith(f"/defcon-{ver}"):
    print(f"build-defcon: note: [defcon].binary_file is {c['defcon'].get('binary_file')!r}, not .../defcon-{ver}", file=sys.stderr)
if old != sha:
    open(p, "w").write(new)
    print(f"private.toml: [defcon].binary_sha256 updated")
else:
    print(f"private.toml: [defcon].binary_sha256 already this binary")
PY
if [[ -f $ROOT/lab/lab.override.toml ]]; then
  (cd "$ROOT" && python3 -I -B lab/mkconfig.py >/dev/null) && echo "lab/lab.toml regenerated"
fi

install -d -m 0700 "$TARBALLS"
git -C "$(git -C "$SRC" rev-parse --show-toplevel)" archive --format=tar.gz --prefix=defcon/ -o "$TARBALLS/defcon-$VERSION.tar.gz" "HEAD:$PREFIX"
chmod 0600 "$TARBALLS/defcon-$VERSION.tar.gz"
echo "source: $TARBALLS/defcon-$VERSION.tar.gz ($COMMIT)"

if [[ -n $FIXSET ]]; then
  [[ -d $FIXSET/files ]] || die "--fixset: $FIXSET/files does not exist"
  install -m 0755 "$BIN" "$FIXSET/files/defcon-$VERSION"
  (cd "$FIXSET/files" && sha256sum "defcon-$VERSION" > "defcon-$VERSION.sha256")
  install -m 0600 "$TARBALLS/defcon-$VERSION.tar.gz" "$FIXSET/files/defcon-$VERSION.tar.gz"
  echo "fix set: $FIXSET/files/defcon-$VERSION (+ .sha256, source tarball)"
fi
echo "defcon $VERSION ($COMMIT): sha256 $SHA"
