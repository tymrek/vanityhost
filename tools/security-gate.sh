#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# shellcheck disable=SC2015  # "A && ok || bad": ok always succeeds
# security-gate.sh: the dependency and secrets part of the pre-go-live gate
# (docs/security-review.md §5 item 6, docs/security-review-results.md §7). Run on crash.
#
# usage: tools/security-gate.sh [--pip-audit-in-lab]
#   cargo audit       components/defcon and components/clusterwatch: any vulnerability FAILs
#                     (warnings: unmaintained/yanked are printed, accepted in the results doc)
#   gitleaks          the whole history (--all), with .gitleaksignore: any leak FAILs
#   pip-audit         roles/honey/constraints.txt: any vulnerability not listed in
#                     KNOWN_PIP below FAILs (those are filed: SR-30)
#   check-private     every commit (tools/check-private.py commits --all)
#   golden-diff mask  tools/test-golden-diff-mask.py
#   roles             lib/roles.py check (every manifest, roles/_template included); shellcheck on
#                     every roles/*/hooks/*.sh and roles/*/tests/*.sh; no curl/wget in a hook
#                     without sha256sum -c, no pip install without --require-hashes --no-deps
#                     (docs/design/role-template.md §2.6, Decision #8); every defcon rule a role
#                     ships replays its samples through defcon (tools/role-rule-samples.py)
#   --pip-audit-in-lab  run pip-audit in the lab VM (crash has none): needs the lab running
# A missing tool is a FAIL, never a skip. Exit: 0 all passed · 1 a check failed · 2 usage.
set -uo pipefail
ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
cd "$ROOT" || exit 2
LAB=0
case ${1:-} in --pip-audit-in-lab) LAB=1 ;; "") ;; *) sed -n '2,/^set -uo/p' "$0" | sed '$d; s/^# \{0,1\}//' >&2; exit 2 ;; esac
# filed advisories (docs/security-review-results.md SR-29/SR-30): remove an entry when fixed
# SR-30 (pyasn1, setuptools, urllib3). The Twisted 26.4.0 advisories (SR-29) are gone with 26.10.0
# (2026-12-04) and no longer listed: a downgrade fails the gate.
KNOWN_PIP="CVE-2026-119196 CVE-2026-119194 CVE-2026-119197 CVE-2026-119195 GHSA-xmj3-9gf7-h52w
PYSEC-2026-4177 PYSEC-2026-4176 PYSEC-2026-4175"
N=0 F=0
ok() { echo "PASS  $*"; N=$((N + 1)); }
bad() { echo "FAIL  $*"; N=$((N + 1)); F=$((F + 1)); }
need() { command -v "$1" > /dev/null || { bad "$1 not installed"; return 1; }; }

if need cargo-audit; then
  for c in defcon clusterwatch; do
    if out=$(cd "components/$c" && cargo audit --json 2>/dev/null); then
      v=$(python3 -I -c 'import json, sys; d = json.load(sys.stdin); print(d["vulnerabilities"]["count"], sum(len(x) for x in d.get("warnings", {}).values()))' <<<"$out") || { bad "cargo audit $c: unreadable output"; continue; }
      [[ ${v% *} == 0 ]] && ok "cargo audit $c: 0 vulnerabilities (${v#* } warnings)" || bad "cargo audit $c: ${v% *} vulnerabilities"
    else
      bad "cargo audit $c: vulnerabilities found or audit failed (cd components/$c && cargo audit)"
    fi
  done
fi
if need gitleaks; then
  if out=$(gitleaks detect --log-opts=--all --no-banner --redact . 2>&1); then ok "gitleaks: no leaks in the history"
  else bad "gitleaks: $(tail -n 1 <<<"$out")"; fi
fi
pa() { if [[ $LAB -eq 1 ]]; then
    "$ROOT/lab/lab-put.sh" roles/honey/constraints.txt /root/constraints.txt > /dev/null &&
      "$ROOT/lab/vbox-lab.sh" run sh -c 'test -x /root/pa/bin/pip-audit || { apt-get install -y -qq python3-venv > /dev/null && python3 -m venv /root/pa && /root/pa/bin/pip install -q pip-audit; } > /dev/null 2>&1; /root/pa/bin/pip-audit -r /root/constraints.txt --no-deps --disable-pip --progress-spinner off -f json 2>/dev/null'
  else pip-audit -r roles/honey/constraints.txt --no-deps --disable-pip --progress-spinner off -f json 2>/dev/null; fi; }
if [[ $LAB -eq 1 ]] || need pip-audit; then
  out=$(pa)
  new=$(python3 -I -c '
import json, sys
known = set(sys.argv[1].split())
d = json.loads(sys.stdin.read())
deps = d["dependencies"]
if not deps: sys.exit("no packages audited")
print(" ".join(f"{p['"'"'name'"'"']}:{v['"'"'id'"'"']}" for p in deps for v in p.get("vulns", []) if v["id"] not in known) or "-", len(deps))' "$KNOWN_PIP" <<<"$out") || new="ERR"
  if [[ $new == ERR ]]; then bad "pip-audit: no usable output"
  elif [[ ${new% *} == - ]]; then ok "pip-audit: ${new#* } packages, no advisory beyond the filed SR-30"
  else bad "pip-audit: new advisories: ${new% *}"; fi
fi
python3 -I tools/check-private.py commits --all > /dev/null 2>&1 && ok "check-private: every commit" || bad "check-private commits --all"
python3 -I tools/test-golden-diff-mask.py > /dev/null 2>&1 && ok "golden-diff masking" || bad "tools/test-golden-diff-mask.py"
# role manifests and hooks (Decision #8)
out=$(python3 -I lib/roles.py check 2>&1) && out2=$(python3 -I lib/roles.py check _template 2>&1) &&
  ok "roles: every manifest valid ($(tail -n 1 <<<"$out" | sed 's/^roles.py: //'); the skeleton too)" ||
  bad "roles: lib/roles.py check: $(grep -m 3 FAIL <<<"$out${out2:-}" | tr '\n' ' ')"
mapfile -t rsh < <(find roles -path 'roles/*/hooks/*.sh' -o -path 'roles/*/tests/*.sh' | sort)
if [[ ${#rsh[@]} -eq 0 ]]; then bad "roles: no hook or test script found (roles/_template has both): the shellcheck proves nothing"
elif need shellcheck; then
  out=$(shellcheck -x "${rsh[@]}" 2>&1) && ok "roles: shellcheck clean (${#rsh[@]} hook/test scripts)" || bad "roles: shellcheck: $(grep -c '^In ' <<<"$out") findings (shellcheck -x roles/*/hooks/*.sh roles/*/tests/*.sh)"
fi
unpinned=$(python3 -I - <<'PY'
import glob, re
bad = []
for f in sorted(glob.glob("roles/*/hooks/*.sh")):
    text = open(f, encoding="utf-8").read()
    code = [ln for ln in text.splitlines() if not ln.lstrip().startswith("#")]
    for i, ln in enumerate(code):
        if re.search(r"\b(curl|wget)\b", ln) and "sha256sum -c" not in "\n".join(code):
            bad.append(f"{f}: curl/wget without sha256sum -c")
        if re.search(r"\bpip3?\s+install\b", ln) and not ("--require-hashes" in ln and "--no-deps" in ln):
            bad.append(f"{f}: pip install without --require-hashes --no-deps")
print("\n".join(sorted(set(bad))))
PY
)
nh=$(find roles -path 'roles/*/hooks/*.sh' | wc -l)
if [[ $nh -eq 0 ]]; then bad "roles: no hook found (roles/_template has one): the download scan proves nothing"
elif [[ -z $unpinned ]]; then ok "roles: no unpinned download in $nh hook(s)"
else bad "roles: unpinned downloads: $(tr '\n' ' ' <<<"$unpinned")"; fi
# the forged-line test: every [[defcon_rules]] sample through the real defcon (--replay), with
# the defcon.toml rendered from config.example.toml; a positive control runs first
GT=$(mktemp -d)
if ! (cd components/defcon && cargo build --release -q 2>/dev/null); then bad "roles: defcon doesn't build: the rule samples can't be replayed"
elif ! python3 -I lib/render.py config.example.toml "$GT/r" > /dev/null 2>&1; then bad "roles: render of config.example.toml failed: no defcon.toml for the replay"
else
  out=$(python3 -I tools/role-rule-samples.py components/defcon/target/release/defcon "$GT/r/logmon/etc/defcon/defcon.toml" 2>&1) &&
    ok "roles: $(tail -n 1 <<<"$out" | sed 's/^role-rule-samples: //')" || bad "roles: rule samples: $(grep -m 3 -E 'FAIL|control' <<<"$out" | tr '\n' ' ')"
fi
rm -rf -- "$GT"
[[ $N -ge 10 ]] || bad "only $N checks ran (expected 10)"
echo "security-gate: $((N - F)) passed, $F failed"
[[ $F -eq 0 ]]
