#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# shellcheck disable=SC2015  # "A && ok || bad": ok always succeeds
# roles/@@{role}/tests/lab.sh: @@{role}'s real-event lab test. Restores the lab snapshot,
# pushes the tree, applies 07-roles twice (the second run: 0 changed), then makes REAL events
# happen (real traffic, a real refused connection) and follows each from the source journal to
# logmon to defcon --replay. Never `logger -t <daemon>` in place of the daemon (a forged line
# proves only that defcon reads forged lines), except in a test that a forgery is rejected.
set -euo pipefail
HERE=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
ROOT=$(cd -- "$HERE/../../.." && pwd)
cd "$ROOT"
# shellcheck source=lab/testlib.sh
. lab/testlib.sh
LAB=(lab/vbox-lab.sh)
run() { "${LAB[@]}" run "$@"; }
"${LAB[@]}" restore 10-selftest | tail -n 1
"${LAB[@]}" push > /dev/null
out=$(run phases/07-roles.sh -c lab/lab.toml apply 2>&1) && ok "07-roles applied" || bad "07-roles failed: $(tail -n 3 <<<"$out")"
out=$(run phases/07-roles.sh -c lab/lab.toml apply 2>&1) || true
grep -q " 0 changed" <<<"$out" && ok "the second run changed nothing" || bad "the second run changed something"
# TODO: a real event and its alert, e.g. a refused egress attempt from the container:
#   run incus exec @@{role} -- timeout 3 bash -c '</dev/tcp/10.0.0.1/80' || true
#   then the FWD-DROP line on logmon and defcon --replay's verdict
bad "TODO: @@{role}'s real-event checks are not written yet"
done_
