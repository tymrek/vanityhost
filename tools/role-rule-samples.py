#!/usr/bin/env python3
"""role-rule-samples.py: the forged-line test for every defcon rule a role ships
(docs/design/role-template.md, policy 2026-12-10). Each [[defcon_rules]] sample is replayed,
alone, through the real defcon (--replay, sends nothing) with a rendered defcon.toml; the
rule must fire at one of its declared levels. A positive control (a vh-updates PIN-STALE
line -> pin-stale DEFCON 3) runs first, so a broken replay can't pass by finding nothing.

Forgery (addendum 2, 2026-12-10): logmon names every line by its sender's address, so a
line some other container sends carries that container's name, never the role's. For every
sample, forged variants replace the sender's name: another container ("vcforger"), and, for a
sample the host sends (a kernel/firewall line), the role's own container. A forged variant must
not raise the rule at any level: the rule is bound to its trusted source, not to text a
compromised container can write. A forgery control runs too: a vh-updates PIN-STALE forged by
a container must not raise pin-stale (the host-only rules are bound by source name).
A sample may hold several lines ("\n"-separated, a burst rule's N lines in T): they are
replayed together, and forged together.

usage: tools/role-rule-samples.py DEFCON_BINARY DEFCON_TOML [ROOT]   (ROOT: a repo copy, for tests)
exit: 0 every sample raised its rule and no forgery did · 1 otherwise · 2 usage or a control failed
"""
import os
import re
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))
import roles as R  # noqa: E402

CONTROL = ("2026-12-10T12:00:00+00:00 irc vh-updates:  PIN-STALE role=vccontrol pin=vccontrol "
           "version=1 pinned=2020-01-01 age_days=2535 threshold_days=180", "pin-stale", [3])


FORGER = "vcforger"


def forge(sample, name):
    """the same line(s), sent by NAME: logmon's second field is the sender's name"""
    return "\n".join(re.sub(r"^(\S+) \S+ ", lambda m: f"{m[1]} {name} ", ln, count=1) for ln in sample.split("\n"))


def senders(sample):
    return {ln.split()[1] for ln in sample.split("\n")}


def fired(binary, cfg, line):
    """{(level, rule)} the replay of these line(s) raised"""
    with tempfile.NamedTemporaryFile("w", suffix=".log", delete=False) as f:
        f.write(line + "\n")
    try:
        out = subprocess.run([binary, "--config", cfg, "--replay", f.name],
                             capture_output=True, text=True, timeout=30, check=True).stdout
    finally:
        os.unlink(f.name)
    table = out.split("level  rule", 1)[1] if "level  rule" in out else ""
    return {(int(m[1]), m[2]) for m in re.finditer(r"^\s*(\d)\s+(\S+)\s+\d+$", table, re.M)}


def main():
    if len(sys.argv) not in (3, 4):
        print(__doc__, file=sys.stderr)
        return 2
    binary, cfg = sys.argv[1:3]
    root = sys.argv[3] if len(sys.argv) == 4 else R.ROOT
    line, rule, levels = CONTROL
    try:
        got = fired(binary, cfg, line)
    except (OSError, subprocess.SubprocessError) as e:
        print(f"role-rule-samples: control: defcon --replay failed: {e}", file=sys.stderr)
        return 2
    if not any((lv, rule) in got for lv in levels):
        print(f"role-rule-samples: control: {rule} not raised ({sorted(got)}): the replay proves nothing", file=sys.stderr)
        return 2
    got = fired(binary, cfg, forge(line, FORGER))
    if any(r_ == rule for _, r_ in got):
        print(f"role-rule-samples: forgery control: {rule} raised by a container's forged line ({sorted(got)})", file=sys.stderr)
        return 2
    ms, errs = R.discover(root, [n for n in R.role_dirs(root) if n != "_template"])
    if not R.role_dirs(root):
        ms, errs = [], []
    if errs:
        print("role-rule-samples: manifests don't validate: " + "; ".join(errs[:3]), file=sys.stderr)
        return 1
    n, nf, bad = 0, 0, []
    for m in ms:
        own = [R.ct_name(m["name"], u["suffix"]) for u in R.units(m)]
        for r in m["defcon_rules"]:
            for s in r["samples"]:
                n += 1
                got = fired(binary, cfg, s)
                if not any((lv, r["id"]) in got for lv in r["levels"]):
                    bad.append(f"{m['name']}: {r['id']} (levels {r['levels']}) not raised by {s!r}: got {sorted(got)}")
                # forged: another container; and, for a line the host sends, the role's own
                fakes = [FORGER] + [c for c in own[:1] if c not in senders(s) and senders(s) - set(own)]
                for who in fakes:
                    nf += 1
                    got = fired(binary, cfg, forge(s, who))
                    hit = sorted(lv for lv, rid in got if rid == r["id"])
                    if hit:
                        bad.append(f"{m['name']}: {r['id']} raised (levels {hit}) by a FORGED line from {who!r}: "
                                   f"the rule trusts text, not the sender: {forge(s, who)!r}")
    for b in bad:
        print("FAIL  " + b)
    print(f"role-rule-samples: control ok; {n} sample(s), {nf} forged variant(s); {len(bad)} failure(s)"
          + ("" if n else " (no migrated role ships a rule yet)"))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
