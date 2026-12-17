#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Offline unit tests for tools/tarpit-ports.

usage: python3 -I tools/test-tarpit-ports.py

Checks:
  1. Zero excluded ports ever drawn across 200 seeds and periods:
     - < 1024 (privileged)
     - >= 32768 (Linux/IANA ephemeral)
     - /etc/services TCP/UDP named ports
     - 65-roles database ports
     - fixed tarpit ports (22, 2222, 22222)
     - enabled roles' ports from config.toml + extra --exclude
  2. Deterministic for the same (seed, period) regardless of day within the period.
  3. Different rotating sets across adjacent periods and across different seeds.
  4. Exact count N (including 0, 1, 8, 16) and sorted deduplicated all_ports.
  5. CLI JSON output, atomic file write, --nft-out snippet, and --check pass/drift.
  6. Fails closed without a seed.

Exit: 0 all passed · 1 a check failed.
"""
import datetime
import importlib.machinery
import importlib.util
import json
import os
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOL = os.path.join(ROOT, "tools", "tarpit-ports")

loader = importlib.machinery.SourceFileLoader("tarpit_ports", TOOL)
spec = importlib.util.spec_from_loader("tarpit_ports", loader)
tp = importlib.util.module_from_spec(spec)
loader.exec_module(tp)

N = {"ok": 0, "bad": 0}


def ok(msg):
    N["ok"] += 1
    print(f"PASS  {msg}")


def bad(msg):
    N["bad"] += 1
    print(f"FAIL  {msg}")


def check(cond, msg, detail=""):
    if cond:
        ok(msg)
    else:
        bad(f"{msg}" + (f" ({detail})" if detail else ""))


def main():
    services_ports = tp.parse_services("/etc/services")
    check(len(services_ports) > 100 and 22 in services_ports and 443 in services_ports,
          f"/etc/services parsed ({len(services_ports)} ports)")

    # Synthetic config with enabled built-in roles (using non-/etc/services high ports to test exclusion!)
    sample_cfg = {
        "host": {"hostname": "testbox"},
        "site": {"domain": "example.com"},
        "uplink": {"block": "198.51.100.216/29"},
        "wireguard": {"listen_port": 21820},
        "logging": {"port": 15140},
        "updates": {"apt_proxy": "http://10.10.10.1:23142"},
        "roles": {
            "www": {"enabled": True, "tcp_ports": [80, 443, 18080], "udp_ports": [443, 18443]},
            "ns": {"enabled": True},
            "znc": {"enabled": True, "port": 16697},
            "honey": {"enabled": True},
            "tarpit": {"enabled": True, "honeynet_ip": "10.10.20.221"},
        },
        "honey": {
            "services": {
                "ssh": {"enabled": True, "port": 22},
                "custom_on": {"enabled": True, "port": 24444},
                "custom_off": {"enabled": False, "port": 24445},
            }
        },
        "canary": {
            "services": {
                "mysql": {"enabled": True, "port": 3306},
                "decoy_hi": {"enabled": True, "port": 25555},
            }
        },
    }
    cfg_ports = tp.ports_from_config(sample_cfg, repo_root=ROOT)
    expected_cfg = {21820, 15140, 23142, 80, 443, 18080, 18443, 53, 16697, 22, 24444, 3306, 25555}
    check(expected_cfg.issubset(cfg_ports) and 24445 not in cfg_ports,
          "config.toml extracts enabled role ports and ignores disabled honey service",
          f"got={sorted(cfg_ports)}")

    extra_excl = {19999, 20001}
    all_forbidden = (
        set(range(0, 1024))
        | set(range(32768, 65536))
        | services_ports
        | set(tp.DB_PORTS)
        | set(tp.DEFAULT_FIXED)
        | cfg_ports
        | extra_excl
    )

    # 1. Zero excluded ports ever drawn across 200 seeds/weeks
    violations = []
    base_day = datetime.date(2026, 1, 5)
    for i in range(200):
        day = base_day + datetime.timedelta(days=7 * (i % 52))
        res = tp.compute(
            seed=f"install-seed-{i:03d}",
            day=day,
            period="weekly",
            count=8,
            cfg=sample_cfg,
            extra_exclude=extra_excl,
            repo_root=ROOT,
        )
        rot = res["rotating_ports"]
        if len(rot) != 8 or len(set(rot)) != 8 or rot != sorted(rot):
            violations.append(f"bad shape/count at {i}: {rot}")
        hit = set(rot) & all_forbidden
        if hit:
            violations.append(f"forbidden port(s) {sorted(hit)} at seed {i}")
    check(not violations, "zero excluded ports drawn across 200 seeds/periods (count=8, unique, sorted)",
          "; ".join(violations[:3]))

    # 2. Deterministic within the same ISO week (Mon..Sun all produce identical ports)
    mon = datetime.date(2026, 12, 7)   # 2026-W50 Monday
    thu = datetime.date(2026, 12, 10)  # 2026-W50 Thursday
    sun = datetime.date(2026, 12, 13)  # 2026-W50 Sunday
    r_mon = tp.compute("seed-alpha", mon, cfg=sample_cfg, repo_root=ROOT)
    r_thu = tp.compute("seed-alpha", thu, cfg=sample_cfg, repo_root=ROOT)
    r_sun = tp.compute("seed-alpha", sun, cfg=sample_cfg, repo_root=ROOT)
    check(r_mon["period_key"] == "2026-W50"
          and r_mon["rotating_ports"] == r_thu["rotating_ports"] == r_sun["rotating_ports"],
          "deterministic within ISO week 2026-W50 (Mon/Thu/Sun identical)",
          f"{r_mon['rotating_ports']} vs {r_sun['rotating_ports']}")

    # 3. Different rotating sets across adjacent weeks and across different seeds
    next_wk = datetime.date(2026, 12, 14)  # 2026-W51 Monday
    r_w51 = tp.compute("seed-alpha", next_wk, cfg=sample_cfg, repo_root=ROOT)
    r_beta = tp.compute("seed-beta", thu, cfg=sample_cfg, repo_root=ROOT)
    check(r_w51["period_key"] == "2026-W51" and r_w51["rotating_ports"] != r_thu["rotating_ports"],
          "adjacent weeks produce different rotating port sets",
          f"W50={r_thu['rotating_ports']} W51={r_w51['rotating_ports']}")
    check(r_beta["rotating_ports"] != r_thu["rotating_ports"],
          "different install seeds produce different rotating port sets")

    # 4. Exact count N across multiple values (0, 1, 8, 16)
    counts_ok = True
    for n in (0, 1, 8, 16):
        r = tp.compute("seed-count", thu, count=n, cfg=sample_cfg, repo_root=ROOT)
        if len(r["rotating_ports"]) != n or len(r["all_ports"]) != n + len(tp.DEFAULT_FIXED):
            counts_ok = False
    check(counts_ok, "exact count N honored for N in (0, 1, 8, 16)")

    # 5. CLI tests: atomic JSON write, --nft-out, --check pass & drift, fail-closed without seed
    with tempfile.TemporaryDirectory() as d:
        out_json = os.path.join(d, "ports.json")
        out_nft = os.path.join(d, "tarpit-ports.nft")
        seed_file = os.path.join(d, "seed")
        with open(seed_file, "w", encoding="utf-8") as f:
            f.write("cli-seed-12345\n")

        p = subprocess.run(
            [sys.executable, "-I", TOOL, "--seed-file", seed_file, "--date", "2026-12-10",
             "--out", out_json, "--nft-out", out_nft],
            capture_output=True, text=True,
        )
        check(p.returncode == 0, "CLI writes JSON and nftables snippet atomically", p.stderr)

        with open(out_json, encoding="utf-8") as f:
            data = json.load(f)
        check(data["schema_version"] == 1 and data["period_key"] == "2026-W50"
              and data["fixed_ports"] == [22, 2222, 22222] and len(data["rotating_ports"]) == 8
              and data["all_ports"] == sorted(data["fixed_ports"] + data["rotating_ports"]),
              "JSON schema and fields valid")

        nft_text = open(out_nft, encoding="utf-8").read()
        check("define TARPIT_FIXED_PORTS = { 22, 2222, 22222 }" in nft_text
              and "define TARPIT_ROTATING_PORTS = {" in nft_text
              and "define TARPIT_ALL_PORTS = {" in nft_text,
              "nftables define snippet contains fixed, rotating, and all port sets")

        # --check passes for same date, fails (exit 1) for next week
        p_ok = subprocess.run(
            [sys.executable, "-I", TOOL, "--seed-file", seed_file, "--date", "2026-12-10",
             "--check", out_json],
            capture_output=True, text=True,
        )
        p_drift = subprocess.run(
            [sys.executable, "-I", TOOL, "--seed-file", seed_file, "--date", "2026-12-17",
             "--check", out_json],
            capture_output=True, text=True,
        )
        check(p_ok.returncode == 0 and p_drift.returncode == 1,
              "--check exits 0 when current and 1 on rotation drift",
              f"ok={p_ok.returncode} drift={p_drift.returncode}")

        # Fail closed with no seed and no config
        p_noseed = subprocess.run(
            [sys.executable, "-I", TOOL, "--date", "2026-12-10"],
            capture_output=True, text=True,
        )
        check(p_noseed.returncode == 2, "CLI refuses to run without a seed (exit 2)",
              f"rc={p_noseed.returncode}")

    print(f"\ntest-tarpit-ports: {N['ok']} passed, {N['bad']} failed")
    return 1 if N["bad"] else 0


if __name__ == "__main__":
    sys.exit(main())
