#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Offline tests of vh-backup: fake exports (the manifest format of vh-backup-export) pulled
from a local directory (rsync without ssh), a real restic (the pinned 0.19.1), a real age,
and a local webhook stub. No network, no host.

usage: python3 -I components/backup/test_backup.py [RESTIC] [AGE_DIR]
  RESTIC   default lab/vbox/build/tools/restic-0.19.1 (its sha256 is the pin it checks)
  AGE_DIR  holding age and age-keygen; default lab/vbox/build/tools/age-deb/usr/bin (Debian's age: lab/lab-age.sh)
Exit: 0 every check passed · 1 a check failed (or fewer ran than expected).
"""
import hashlib
import http.server
import json
import os
import platform
import shutil
import subprocess
import sys
import tempfile
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
VHB = os.path.join(HERE, "vh-backup")
FAILED = []
N_CHECKS = [0]
EXPECTED_CHECKS = 29   # a run with another number of checks is a FAIL


def check(cond, msg):
    print(("PASS  " if cond else "FAIL  ") + msg)
    N_CHECKS[0] += 1
    if not cond:
        FAILED.append(msg)
    return cond


class Stub(http.server.BaseHTTPRequestHandler):
    posts = []

    def do_POST(self):
        n = int(self.headers.get("Content-Length", 0))
        Stub.posts.append(self.rfile.read(n).decode())
        self.send_response(204)
        self.end_headers()

    def log_message(self, *a):
        pass


def sha(p):
    return hashlib.sha256(open(p, "rb").read()).hexdigest()


def make_export(outbox, site, exported, age, recipient, plaintext_secret=False, tamper=False):
    cur = os.path.join(outbox, "current")
    if os.path.exists(cur):
        shutil.rmtree(cur)
    os.makedirs(os.path.join(cur, "site"))
    os.makedirs(os.path.join(cur, "dns"))
    for rel, data in site.items():
        p = os.path.join(cur, "site", rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        open(p, "wb").write(data)
    open(os.path.join(cur, "dns", "db.example.com"), "w").write("@ IN SOA ns1 h 2026120301 1 1 1 1\n")
    sec = os.path.join(cur, "secrets-host.age")
    if plaintext_secret:
        open(sec, "w").write("PrivateKey = not-encrypted\n")
    else:
        src = tempfile.mkdtemp()
        os.makedirs(os.path.join(src, "etc/wireguard"))
        open(os.path.join(src, "etc/wireguard/host.key"), "w").write("fake-wireguard-private-key\n")
        tar = subprocess.run(["tar", "-C", src, "-cf", "-", "etc"], capture_output=True, check=True).stdout
        subprocess.run([age, "-r", recipient, "-o", sec], input=tar, check=True)
        shutil.rmtree(src)
    files = {}
    for d, _, names in os.walk(cur):
        for n in names:
            p = os.path.join(d, n)
            files[os.path.relpath(p, cur)] = {"size": os.path.getsize(p), "sha256": sha(p)}
    m = {"format": 1, "host": "testhost", "exported": int(exported), "vanityhost": "test",
         "defcon": {"version": "0.4.4", "sha256": "-"}, "parts": ["dns", "secrets-host", "site"],
         "bytes": sum(v["size"] for v in files.values()), "files": files}
    json.dump(m, open(os.path.join(cur, "manifest.json"), "w"))
    if tamper:   # content changed after the manifest was written
        open(os.path.join(cur, "dns", "db.example.com"), "a").write("evil IN A 192.0.2.66\n")


def main():
    restic = sys.argv[1] if len(sys.argv) > 1 else os.path.join(ROOT, "lab/vbox/build/tools/restic-0.19.1")
    agedir = sys.argv[2] if len(sys.argv) > 2 else os.path.join(ROOT, "lab/vbox/build/tools/age-deb/usr/bin")
    age, keygen = os.path.join(agedir, "age"), os.path.join(agedir, "age-keygen")
    for p in (restic, age, keygen):
        if not os.access(p, os.X_OK):
            check(False, f"{p} not found: can't run these tests")
            print(f"FAILED: {len(FAILED)}")
            return 1
    t = tempfile.mkdtemp(prefix="vhb-test-")
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Stub)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        ident = os.path.join(t, "paper.agekey")
        subprocess.run([keygen, "-o", ident], capture_output=True, check=True)
        recipient = subprocess.run([keygen, "-y", ident], capture_output=True, text=True, check=True).stdout.strip()
        outbox = os.path.join(t, "outbox")
        os.makedirs(outbox)
        pw = os.path.join(t, "pw")
        open(pw, "w").write("correct horse battery staple\n")
        os.chmod(pw, 0o600)
        hook = os.path.join(t, "webhook")
        open(hook, "w").write(f"http://127.0.0.1:{srv.server_address[1]}/hook\n")
        home = os.path.join(t, "home")
        env = {**os.environ, "HOME": home, "TZ": "UTC"}

        def write_cfg(name, **over):
            c = {"title": "test", "remote": outbox, "restic_binary": restic,
                 "restic_sha256": {platform.machine(): sha(restic)}, "repository": os.path.join(t, "repo"),
                 "password_file": pw, "webhook_file": hook, "stale_hours": 36, "age_binary": age,
                 "max_pull_mb_min": 1, "keep_daily": 14, "keep_weekly": 8, "keep_monthly": 12}
            c.update(over)
            path = os.path.join(t, name + ".toml")
            with open(path, "w") as f:
                for k, v in c.items():
                    if isinstance(v, dict):
                        continue
                    f.write(f"{k} = {json.dumps(v)}\n")
                for k, v in c.items():
                    if isinstance(v, dict):
                        f.write(f"[{k}]\n" + "".join(f"{a} = {json.dumps(b)}\n" for a, b in v.items()))
            return path

        def run(cfgpath, *args):
            Stub.posts.clear()
            r = subprocess.run([sys.executable, "-I", VHB, "--config", cfgpath, *args],
                               capture_output=True, text=True, env=env)
            time.sleep(0.2)
            return r

        def snaps(repo, tag=None):
            e = {**env, "RESTIC_REPOSITORY": repo, "RESTIC_PASSWORD_FILE": pw}
            r = subprocess.run([restic, "snapshots", "--json", *(["--tag", tag] if tag else [])],
                               capture_output=True, text=True, env=e)
            return json.loads(r.stdout or "[]") if r.returncode == 0 else None

        now = time.time()
        site = {f"page{i}.html": f"<p>page {i}</p>\n".encode() * 50 for i in range(10)}

        # ---- config refusals (exit 2, nothing run)
        r = run(write_cfg("noprepo", repository=""))
        check(r.returncode == 2 and "repository is required" in r.stderr, "no repository: config error (exit 2)")
        r = run(write_cfg("bothpw", password_command="echo x"))
        check(r.returncode == 2 and "exactly one of password_command" in r.stderr, "password_command and password_file both: config error")
        r = run(write_cfg("relage", age_binary="age"))
        check(r.returncode == 2 and "age_binary must be an absolute path" in r.stderr, "age_binary by PATH lookup: config error (SR-23)")
        r = run(write_cfg("quotekey", ssh_key="/tmp/it's a key"))
        check(r.returncode == 2 and "quotes, backslashes and control characters" in r.stderr, "an apostrophe in ssh_key: config error (SR-36)")
        os.chmod(pw, 0o644)
        r = run(write_cfg("main"), "init")
        os.chmod(pw, 0o600)
        check(r.returncode == 2 and "mode 0600 or 0400" in r.stderr, "a password file readable by others is refused")
        r = run(write_cfg("needcopy", require_copy=True))
        check(r.returncode == 2 and "require_copy" in r.stderr, "require_copy without copy_to: config error")

        # ---- a restic binary that isn't the pinned one
        r = run(write_cfg("badsha", restic_sha256={platform.machine(): "0" * 64}))
        check(r.returncode == 1 and any("not the pinned" in p for p in Stub.posts),
              "a restic binary with another sha256: refused and alerted (backup-failed)")

        # ---- init, first run, copy
        main_cfg = write_cfg("main", copy_to=os.path.join(t, "copy"), copy_password_file=pw)
        r = run(main_cfg, "init")
        check(r.returncode == 0 and os.path.isfile(os.path.join(t, "repo", "config"))
              and os.path.isfile(os.path.join(t, "copy", "config")), "init: the repository and the copy exist")
        make_export(outbox, site, now - 3600, age, recipient)
        r = run(main_cfg)
        s = snaps(os.path.join(t, "repo"))
        check(r.returncode == 0 and s is not None and len(s) == 1, f"first run: one snapshot (rc {r.returncode}: {r.stderr.strip()[-200:]})")
        st = json.load(open(os.path.join(home, ".local/state/vh-backup/main.json")))
        check(st.get("last_snapshot", "").startswith(s[0]["id"][:8]) if s else False, "the state file names the snapshot")
        c = snaps(os.path.join(t, "copy"))
        # a copy gets its own id; restic records the source's as "original"
        check(bool(s) and c is not None and len(c) == 1 and c[0].get("original") == s[0]["id"],
              "the snapshot was copied to the second repository")
        check(not Stub.posts, "a good run sends no alert")
        check(not os.path.exists(os.path.join(home, "vh-backup/main/staging")), "the staging directory is removed after a good run")

        # ---- anomaly: most of the site replaced -> alerted AND stored
        site2 = {k: (v if i < 3 else b"defaced\n") for i, (k, v) in enumerate(site.items())}
        make_export(outbox, site2, now - 1800, age, recipient)
        r = run(main_cfg)
        tagged = snaps(os.path.join(t, "repo"), "anomaly")
        check(r.returncode == 0 and any("backup-anomaly" in p and "7 of 10 site files" in p for p in Stub.posts),
              "7 of 10 site files replaced: backup-anomaly alerted")
        check(tagged is not None and len(tagged) == 1, "... and the snapshot is stored anyway, tagged anomaly")

        # ---- shrink by size
        make_export(outbox, {"page0.html": b"x"}, now - 1700, age, recipient)
        r = run(main_cfg)
        check(r.returncode == 0 and any("site size down" in p for p in Stub.posts), "site size down >50%: backup-anomaly")

        # ---- pull cap: 10x the previous export (and at least max_pull_mb_min)
        big = {"big.bin": os.urandom(3_000_000)}
        make_export(outbox, big, now - 1600, age, recipient)
        n_before = len(snaps(os.path.join(t, "repo")) or [])
        r = run(main_cfg)
        check(r.returncode == 1 and any("over the pull cap" in p for p in Stub.posts)
              and len(snaps(os.path.join(t, "repo")) or []) == n_before,
              "an export far bigger than the last one: not pulled, alerted, no snapshot")

        # ---- tampered after the manifest; plaintext "secrets"; stale export
        make_export(outbox, site, now - 1500, age, recipient, tamper=True)
        r = run(main_cfg)
        check(r.returncode == 1 and any("differs from the manifest" in p for p in Stub.posts), "a file not matching the manifest: refused, alerted")
        make_export(outbox, site, now - 1400, age, recipient, plaintext_secret=True)
        r = run(main_cfg)
        check(r.returncode == 1 and any("not age ciphertext" in p for p in Stub.posts), "a plaintext secrets file: refused (never stored)")
        make_export(outbox, site, now - 40 * 3600, age, recipient)
        r = run(main_cfg)
        check(r.returncode == 1 and any("h old" in p for p in Stub.posts), "an export 40 h old: backup-failed (stale)")
        st = json.load(open(os.path.join(home, ".local/state/vh-backup/main.json")))
        check("h old" in st.get("last_error", ""), "the state file keeps the last error")

        # ---- restore: manifest verified; secrets decrypted only with an identity
        make_export(outbox, site, now - 600, age, recipient)
        r = run(main_cfg)
        check(r.returncode == 0, "a good run after failures")
        dest = os.path.join(t, "restore1")
        r = run(main_cfg, "restore", "--to", dest)
        check(r.returncode == 0 and os.path.isfile(os.path.join(dest, "site", "page9.html"))
              and not os.path.exists(os.path.join(dest, "secrets")), "restore: site back, manifest verified, no secrets without --secrets")
        dest2 = os.path.join(t, "restore2")
        r = run(main_cfg, "restore", "--to", dest2, "--secrets", ident)
        key = os.path.join(dest2, "secrets", "host", "etc/wireguard/host.key")
        check(r.returncode == 0 and os.path.isfile(key) and open(key).read() == "fake-wireguard-private-key\n",
              "restore --secrets IDENTITY: the WireGuard key decrypted")
        check(os.stat(os.path.join(dest2, "secrets")).st_mode & 0o777 == 0o700, "... into a 0700 directory")
        other = os.path.join(t, "other.agekey")
        subprocess.run([keygen, "-o", other], capture_output=True, check=True)
        r = run(main_cfg, "restore", "--to", os.path.join(t, "restore3"), "--secrets", other)
        check(r.returncode == 1 and "decrypting secrets-host.age failed" in r.stderr, "restore with the wrong identity: fails")
        r = run(main_cfg, "restore", "--to", dest)
        check(r.returncode == 2 and "exists" in r.stderr, "restore into an existing directory: refused")

        # ---- retention: 6 daily exports, keep_daily 3 -> exactly 3 left
        ret_cfg = write_cfg("ret", repository=os.path.join(t, "repo-ret"), keep_daily=3, keep_weekly=0,
                            keep_monthly=0, stale_hours=10 ** 9)
        run(ret_cfg, "init")
        for d in range(6, 0, -1):
            make_export(outbox, site, now - d * 86400, age, recipient)
            run(ret_cfg)
        check(len(snaps(os.path.join(t, "repo-ret")) or []) == 3, "retention: 6 daily exports, keep_daily 3 -> 3 snapshots")

        # ---- status
        r = run(main_cfg, "status")
        check(r.returncode == 0 and "last good" in r.stdout, "status prints the last good backup")
    finally:
        srv.shutdown()
        shutil.rmtree(t, ignore_errors=True)
    if N_CHECKS[0] != EXPECTED_CHECKS:
        check(False, f"{N_CHECKS[0]} checks ran, expected {EXPECTED_CHECKS}")
    print(f"FAILED: {len(FAILED)}" if FAILED else f"all checks passed ({N_CHECKS[0]})")
    return 1 if FAILED else 0


if __name__ == "__main__":
    sys.exit(main())
