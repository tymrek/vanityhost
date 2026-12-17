#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""test-backup-untar.py: offline tests of the backup's container trust boundary
(docs/security.md#backup-trust-boundary): vh-untar, vh-backup-roles export/restore and the
container-facing parts of vh-backup-export.

A fake `incus` on PATH runs `incus exec CT -- ARGV` as ARGV with FAKE/CT as its root (bwrap,
unprivileged); with FAKE_STREAM set, a `tar ... -cf ...` prints that file instead (a crafted,
hostile stream). A fake `age` writes the age header and the plaintext (only the framing is
checked here; real age: lab/test-backup.sh).

  A  hostile streams into vh-backup-roles export: absolute name, '../', a symlink then a file
     through it, a symlink to an outside target (absolute and relative), NUL in a name, a
     newline in a name, a duplicate name, a member outside the path, an oversized stream, an
     oversized database dump. Each: exit 1, the named reason, the sentinel outside untouched,
     nothing created outside the staging directory.
  B  positive control: files (binary), directories, an empty directory and in-tree symlinks,
     plain and sealed, export -> wipe -> restore: byte-identical, same modes, same link
     targets; a second restore changes nothing; no symlink on the host; a hardlink and a FIFO
     skipped and counted.
  C  restore refuses a hostile meta.tsv (a backup from before vh-untar): an absolute name, a
     '..' name, a foreign container, and a host symlink in the plain tree; the sentinel stays.
  D  vh-backup-export's site path: vh-untar extract with the export's arguments: an oversized
     stream, a FIFO (skipped, counted), an escaping symlink (refused), a positive control
     (site-meta.tsv as find prints it, site-links.tsv); the manifest generator on a FIFO
     (fails fast, doesn't block); ct_running and its siblings match names exactly.

Every section asserts its expected number of checks (tests never pass by not looking).
usage: python3 -I -B tools/test-backup-untar.py      exit 0 all passed · 1 a check failed
"""
import hashlib
import io
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SBIN = os.path.join(ROOT, "templates/host/usr/local/sbin")
ROLES = os.path.join(SBIN, "vh-backup-roles")
UNTAR = os.path.join(SBIN, "vh-untar")
EXPORT = os.path.join(SBIN, "vh-backup-export")

N = F = 0
SECTION = {}


def check(sec, cond, what):
    global N, F
    N += 1
    SECTION[sec] = SECTION.get(sec, 0) + 1
    if cond:
        print(f"PASS  {sec}  {what}")
    else:
        F += 1
        print(f"FAIL  {sec}  {what}")


FAKE_INCUS = r'''#!/bin/sh
# fake incus (tools/test-backup-untar.py): exec CT -- ARGV in FAKE/CT; list NAME -f csv -c s|ns
case $1 in
  exec)
    ct=$2; shift 2; [ "$1" = -- ] && shift
    if [ -n "${FAKE_STREAM:-}" ] && [ "$1" = tar ] && case " $* " in *" -cf "*) true ;; *) false ;; esac; then
      exec cat "$FAKE_STREAM"
    fi
    r=$FAKE/$ct
    mkdir -p "$r/usr" "$r/proc" "$r/dev"
    for d in bin lib lib64 sbin; do [ -e "$r/$d" ] || [ -L "$r/$d" ] || ln -s "usr/$d" "$r/$d"; done
    exec bwrap --bind "$r" / --ro-bind /usr /usr --proc /proc --dev /dev --chdir / -- "$@" ;;
  list)
    # like incus: NAME is a prefix filter; prints the matching containers
    shift; pat=""; [ "${1#-}" = "$1" ] && { pat=$1; shift; }
    cols=s; while [ $# -gt 0 ]; do [ "$1" = -c ] && cols=$2; shift; done
    for c in $FAKE_RUNNING; do
      case $c in "$pat"*) if [ "$cols" = ns ]; then echo "$c,RUNNING"; else echo RUNNING; fi ;; esac
    done ;;
  *) echo "fake incus: $*" >&2; exit 99 ;;
esac
'''

FAKE_AGE = r'''#!/bin/sh
# fake age: age -R FILE -o OUT  ->  OUT = header + stdin (plaintext: the test reads it back)
out=""; while [ $# -gt 0 ]; do [ "$1" = -o ] && out=$2; shift; done
{ printf 'age-encryption.org/v1\n'; cat; } > "$out"
'''


class Env:
    def __init__(self):
        self.t = tempfile.mkdtemp(prefix="vh-untar-test-")
        self.bin = self.mk("bin")
        self.fake = self.mk("fake")
        self.outside = self.mk("outside")
        with open(os.path.join(self.outside, "sentinel"), "w") as f:
            f.write("sentinel\n")
        for name, body in (("incus", FAKE_INCUS), ("age", FAKE_AGE)):
            p = os.path.join(self.bin, name)
            with open(p, "w") as f:
                f.write(body)
            os.chmod(p, 0o755)
        with open(os.path.join(self.t, "recipients"), "w") as f:
            f.write("age1test\n")

    def mk(self, *p):
        d = os.path.join(self.t, *p)
        os.makedirs(d, exist_ok=True)
        return d

    def env(self, **kw):
        e = {"PATH": f"{self.bin}:/usr/bin:/bin", "FAKE": self.fake, "LANG": "C.UTF-8"}
        e.update({k: str(v) for k, v in kw.items()})
        return e

    def outside_intact(self):
        try:
            return os.listdir(self.outside) == ["sentinel"] and open(os.path.join(self.outside, "sentinel")).read() == "sentinel\n"
        except OSError:
            return False

    def new_files_outside(self, before, staging):
        """paths created since `before` that are not under staging (nor the fake roots)"""
        now = snapshot(self.t)
        return sorted(p for p in now - before if not p.startswith(staging) and not p.startswith(self.fake))


def snapshot(top):
    out = set()
    for d, dirs, files in os.walk(top):
        for n in dirs + files:
            out.add(os.path.join(d, n))
    return out


def spec_file(env, roles):
    p = os.path.join(env.t, "backup-roles.json")
    with open(p, "w") as f:
        json.dump({"schema_version": 1, "roles": roles}, f)
    return p


def role(name="r", ct="rct", paths=(("/etc/r", "plain"),), db=None):
    return {"role": name, "units": [{"name": ct, "verify_units": []}],
            "paths": [{"path": p, "mode": m, "optional": False} for p, m in paths], "db": db, "host_secrets": []}


def run_roles(env, args, spec, **kw):
    p = subprocess.run([sys.executable, "-I", "-B", ROLES] + args, capture_output=True, text=True,
                       env=env.env(VH_BACKUP_ROLES=spec, **kw), timeout=120)
    return p.returncode, p.stdout + p.stderr


def crafted(path, members):
    """members: (TarInfo kwargs, data or None); PAX so names can carry anything"""
    with tarfile.open(path, "w", format=tarfile.PAX_FORMAT) as t:
        for kw, data in members:
            pax = kw.pop("pax", None)
            ti = tarfile.TarInfo(kw.pop("name"))
            for k, v in kw.items():
                setattr(ti, k, v)
            if pax:
                ti.pax_headers = pax
            if data is not None:
                ti.size = len(data)
            t.addfile(ti, io.BytesIO(data) if data is not None else None)


def F_(name, data=b"x\n", **kw):
    return (dict(name=name, mode=0o644, **kw), data)


def D_(name):
    return (dict(name=name, type=tarfile.DIRTYPE, mode=0o755), None)


def L_(name, target):
    return (dict(name=name, type=tarfile.SYMTYPE, linkname=target, mode=0o777), None)


# ------------------------------------------------------------------------------------- A
def section_a(env):
    os.makedirs(os.path.join(env.fake, "rct", "etc", "r"), exist_ok=True)   # `test -e /etc/r` passes
    spec = spec_file(env, [role()])
    rel_out = os.path.relpath(env.outside, os.path.join(env.t, "new", "roles", "r", "rct"))
    big = b"A" * 300_000
    cases = [
        ("absolute name", [D_("etc/r"), F_(os.path.join(env.outside, "pwn"))], "absolute"),
        ("'../' name", [D_("etc/r"), F_(f"etc/r/../../{rel_out}/pwn")], "'..'"),
        ("symlink then a file through it (absolute target)",
         [D_("etc/r"), L_("etc/r/a", env.outside), F_("etc/r/a/pwn")], "points outside"),
        ("symlink then a file through it (in-tree link, file under it)",
         [D_("etc/r"), D_("etc/r/real"), L_("etc/r/a", "real"), F_("etc/r/a/pwn")], "is under 'etc/r/a', a symlink"),
        ("symlink to an outside target (absolute)", [D_("etc/r"), L_("etc/r/l", "/etc/shadow")], "points outside"),
        ("symlink to an outside target (relative ../)", [D_("etc/r"), L_("etc/r/l", "../../../" + rel_out)], "points outside"),
        ("NUL in a name", [D_("etc/r"), (dict(name="etc/r/x", mode=0o644, pax={"path": "etc/r/a\x00b"}), b"x")], "control character 0x00"),
        ("newline in a name (meta.tsv injection)", [D_("etc/r"), F_("etc/r/a\nrct\tetc/shadow")], "control character 0x0a"),
        ("duplicate name", [D_("etc/r"), F_("etc/r/x", b"1"), F_("etc/r/x", b"2")], "appears twice"),
        ("member outside the path asked for", [D_("etc/r"), F_("etc/cron.d/pwn")], "outside 'etc/r'"),
        ("oversized stream", [D_("etc/r"), F_("etc/r/big", big)], "exceeds the cap of 100000 bytes"),
    ]
    for what, members, reason in cases:
        stream = os.path.join(env.t, "stream.tar")
        crafted(stream, members)
        if what == "NUL in a name":   # the crafted stream must really carry the NUL (else this proves nothing)
            with tarfile.open(stream) as t:
                check("A", "\x00" in t.getmembers()[-1].name, "crafted NUL stream: tarfile reads the NUL back")
        new = os.path.join(env.t, "new")
        shutil.rmtree(new, ignore_errors=True)
        os.makedirs(new)
        before = snapshot(env.t)
        rc, out = run_roles(env, ["export", new, os.path.join(env.t, "recipients")], spec,
                            FAKE_STREAM=stream, MAX_STREAM_BYTES=100_000)
        check("A", rc == 1 and reason in out, f"{what}: refused, exit 1, '{reason}' (got {rc}: {out.strip()[-160:]!r})")
        stray = env.new_files_outside(before, new)
        check("A", env.outside_intact() and stray == [],
              f"{what}: sentinel intact, nothing outside the staging dir (stray: {stray})")
    # an oversized database dump (the dump is a stream too)
    os.makedirs(os.path.join(env.fake, "dbct"), exist_ok=True)
    with open(os.path.join(env.fake, "dbct", "big.db"), "wb") as f:
        f.write(b"D" * 300_000)
    spec = spec_file(env, [dict(role("d", "dbct", paths=()), db={"container": "dbct", "path": "/big.db", "filename": "d.dump",
                                                                    "mode": "plain", "dump": ["cat", "/big.db"], "restore": ["true"]})])
    new = os.path.join(env.t, "new")
    shutil.rmtree(new, ignore_errors=True)
    os.makedirs(new)
    rc, out = run_roles(env, ["export", new, os.path.join(env.t, "recipients")], spec, MAX_STREAM_BYTES=100_000)
    check("A", rc == 1 and "database dump" in out and "exceeds the cap" in out, f"oversized database dump: refused ({out.strip()[-120:]!r})")
    check("A", not os.path.exists(os.path.join(new, "roles", "d", "db", "d.dump")), "oversized database dump: nothing written")
    return 2 * 11 + 1 + 2


# ------------------------------------------------------------------------------------- B
def tree_state(root):
    """{relpath: (type, mode, content sha or link target)} of everything under root"""
    out = {}
    for d, dirs, files in os.walk(root):
        for n in dirs + files:
            p = os.path.join(d, n)
            st = os.lstat(p)
            rel = os.path.relpath(p, root)
            if stat.S_ISLNK(st.st_mode):
                out[rel] = ("l", None, os.readlink(p))
            elif stat.S_ISDIR(st.st_mode):
                out[rel] = ("d", stat.S_IMODE(st.st_mode), None)
            elif stat.S_ISREG(st.st_mode):
                out[rel] = ("f", stat.S_IMODE(st.st_mode), hashlib.sha256(open(p, "rb").read()).hexdigest())
            else:   # a FIFO or device: never opened (it would block)
                out[rel] = ("special", stat.S_IMODE(st.st_mode), None)
    return out


def build_tree(base):
    os.makedirs(os.path.join(base, "sub", "deeper"))
    os.makedirs(os.path.join(base, "empty"))
    with open(os.path.join(base, "plain.txt"), "w") as f:
        f.write("hello\n")
    with open(os.path.join(base, "sub", "bin.dat"), "wb") as f:
        f.write(bytes(range(256)) * 64)
    with open(os.path.join(base, "sub", "deeper", "conf"), "w") as f:
        f.write("k = 1\n")
    os.chmod(os.path.join(base, "sub", "deeper", "conf"), 0o600)
    os.chmod(os.path.join(base, "empty"), 0o700)
    os.symlink("plain.txt", os.path.join(base, "link-same-dir"))
    os.symlink("../plain.txt", os.path.join(base, "sub", "link-up"))
    os.symlink("sub/deeper", os.path.join(base, "link-to-dir"))


def section_b(env):
    n = 0
    for mode in ("plain", "sealed"):
        ct = f"pc{mode}"
        live = os.path.join(env.fake, ct, "etc", "r")
        build_tree(live)
        # skipped and counted: a hardlink (tar stores one of the two names as the file, the
        # other as a hardlink: which one is tar's choice) and a FIFO
        with open(os.path.join(live, "hl-a"), "w") as f:
            f.write("linked\n")
        os.link(os.path.join(live, "hl-a"), os.path.join(live, "hl-b"))
        os.mkfifo(os.path.join(live, "fifo"))
        HL = ("hl-a", "hl-b")
        want = {k: v for k, v in tree_state(live).items() if k not in HL + ("fifo",)}
        spec = spec_file(env, [role("r", ct, paths=(("/etc/r", mode),))])
        new = os.path.join(env.t, f"new-{mode}")
        os.makedirs(new)
        rc, out = run_roles(env, ["export", new, os.path.join(env.t, "recipients")], spec)
        check("B", rc == 0, f"{mode}: export ok ({out.strip()[-200:]!r})"); n += 1
        check("B", "1 hardlink" in out and "1 fifo" in out, f"{mode}: the hardlink and the FIFO skipped and counted"); n += 1
        links_on_host = [p for p in snapshot(new) if os.path.islink(p)]
        check("B", links_on_host == [], f"{mode}: no symlink created on the host ({links_on_host})"); n += 1
        sec = None
        if mode == "plain":
            meta = open(os.path.join(new, "roles", "r", "meta.tsv")).read().splitlines()
        else:
            raw = open(os.path.join(new, "secrets-r.age"), "rb").read()
            check("B", raw.startswith(b"age-encryption.org/v1\n"), "sealed: age framing"); n += 1
            sec = os.path.join(env.t, f"sec-{mode}")
            os.makedirs(os.path.join(sec, "r"))
            with tarfile.open(fileobj=io.BytesIO(raw[len(b"age-encryption.org/v1\n"):])) as t:
                names = t.getnames()
                t.extractall(os.path.join(sec, "r"))   # the test's own, trusted tar
            meta = open(os.path.join(sec, "r", "meta.tsv")).read().splitlines()
            check("B", f"{ct}/etc/r/plain.txt" in names and "meta.tsv" in names, f"sealed: members {len(names)}"); n += 1
        # meta: every kept path once (the tree's root etc/r too), links with their target
        # every kept path once: the tree, its root etc/r, and the one hardlink name kept as a file
        check("B", len(meta) == len(want) + 2, f"{mode}: meta.tsv has {len(meta)} lines, want {len(want) + 2}"); n += 1
        check("B", f"{ct}\tetc/r/sub/link-up\t{os.getuid()}\t{os.getgid()}\t777\tl\t../plain.txt" in meta,
              f"{mode}: a symlink's line carries its target"); n += 1
        # wipe the container's tree; restore; compare
        shutil.rmtree(live)
        os.makedirs(os.path.join(env.fake, ct, "etc"), exist_ok=True)
        args = ["restore", new] + ([env.t + f"/sec-{mode}"] if sec else [])
        rc, out = run_roles(env, args, spec)
        check("B", rc == 0 and "changed:" in out, f"{mode}: restore ok ({out.strip()[-200:]!r})"); n += 1
        got = tree_state(live) if os.path.isdir(live) else {}
        hl = [k for k in HL if k in got]
        check("B", len(hl) == 1 and got[hl[0]][2] == hashlib.sha256(b"linked\n").hexdigest(),
              f"{mode}: of the hardlinked pair, exactly one name is backed up and restored ({hl})"); n += 1
        got = {k: v for k, v in got.items() if k not in HL}
        diff = sorted(set(got.items()) ^ set(want.items()))
        check("B", got == want, f"{mode}: restored tree byte-identical, modes and link targets ({len(want)} paths; diff {diff[:4]})"); n += 1
        rc, out = run_roles(env, args, spec)
        check("B", rc == 0 and "unchanged: r" in out and not re.search(r"^changed: ", out, re.M),
              f"{mode}: a second restore changes nothing ({out.strip()[-120:]!r})"); n += 1
    return n


# ------------------------------------------------------------------------------------- C
def section_c(env):
    n = 0
    ct = "oldct"
    os.makedirs(os.path.join(env.fake, ct, "etc", "r"), exist_ok=True)
    spec = spec_file(env, [role("r", ct)])
    uid, gid = os.getuid(), os.getgid()
    cases = [
        ("absolute name", f"{ct}\t{env.outside}/sentinel\t{uid}\t{gid}\t644\tf\n", "absolute"),
        ("'..' name", f"{ct}\tetc/r/../../../outside/sentinel\t{uid}\t{gid}\t644\tf\n", "'..'"),
        ("a container the role doesn't have", f"ns\tetc/r/x\t{uid}\t{gid}\t644\tf\n", "isn't one of this role's"),
        ("a host symlink in the plain tree", f"{ct}\tetc/r/a/sentinel\t{uid}\t{gid}\t644\tf\n", "not readable in the backup"),
    ]
    for what, line, reason in cases:
        frm = os.path.join(env.t, "old-backup")
        shutil.rmtree(frm, ignore_errors=True)
        base = os.path.join(frm, "roles", "r")
        os.makedirs(os.path.join(base, ct, "etc", "r"))
        os.symlink(env.outside, os.path.join(base, ct, "etc", "r", "a"))   # what an old export could leave
        with open(os.path.join(base, "meta.tsv"), "w") as f:
            f.write(line)
        rc, out = run_roles(env, ["restore", frm], spec)
        pushed = os.path.exists(os.path.join(env.fake, ct, "outside")) or os.path.exists(os.path.join(env.fake, ct, "etc", "r", "a"))
        check("C", rc == 1 and reason in out, f"restore, hostile meta.tsv ({what}): refused, '{reason}' ({out.strip()[-140:]!r})"); n += 1
        check("C", env.outside_intact() and not pushed, f"restore, hostile meta.tsv ({what}): sentinel intact, nothing pushed"); n += 1
    return n


# ------------------------------------------------------------------------------------- D
def untar(env, dest, stream, cap=100_000, extra=()):
    p = subprocess.run([sys.executable, "-I", "-B", UNTAR, "extract", dest, "--max-bytes", str(cap),
                        "--meta", dest + ".meta", "--links", dest + ".links", *extra, "--", "cat", stream],
                       capture_output=True, text=True, env=env.env(), timeout=60)
    return p.returncode, p.stderr


def manifest_script():
    s = open(EXPORT).read()
    m = re.search(r"<<'PY' \|\| die \"writing manifest.json failed\"\n(.*?)\nPY\n", s, re.S)
    return m.group(1) if m else None


def section_d(env):
    n = 0
    big = b"B" * 300_000
    fifo = (dict(name="./pipe", type=tarfile.FIFOTYPE, mode=0o644), None)
    cases = [
        ("oversized site stream", [D_("."), F_("./index.html"), F_("./big", big)], 1, "exceeds the cap"),
        ("escaping symlink", [D_("."), L_("./etc", "../../etc")], 1, "points outside"),
        ("escaping symlink (absolute)", [D_("."), L_("./pw", "/etc/passwd")], 1, "points outside"),
        ("a FIFO", [D_("."), F_("./index.html"), fifo], 0, "1 fifo"),
    ]
    for what, members, want_rc, reason in cases:
        stream = os.path.join(env.t, "site.tar")
        crafted(stream, members)
        dest = os.path.join(env.t, "site-" + str(n))
        before = snapshot(env.t)
        rc, err = untar(env, dest, stream)
        check("D", rc == want_rc and reason in err, f"site: {what}: exit {rc}, '{reason}' ({err.strip()[-140:]!r})"); n += 1
        stray = [p for p in env.new_files_outside(before, dest) if not p.startswith(dest + ".")]
        check("D", env.outside_intact() and stray == [], f"site: {what}: sentinel intact, nothing outside DEST (stray {stray})"); n += 1
        if what == "a FIFO":
            kinds = {stat.S_IFMT(os.lstat(p).st_mode) for p in snapshot(dest)}
            check("D", kinds == {stat.S_IFREG}, "site: the FIFO isn't created (only regular files in DEST)"); n += 1
    # positive control: the export's real command line, against a fake www
    www = os.path.join(env.fake, "www", "srv", "www")
    build_tree(www)
    dest = os.path.join(env.t, "site-pc")
    p = subprocess.run([sys.executable, "-I", "-B", UNTAR, "extract", dest, "--max-bytes", "1000000",
                        "--meta", dest + "-meta.tsv", "--links", dest + "-links.tsv", "--",
                        "incus", "exec", "www", "--", "tar", "-C", "/srv/www", "--numeric-owner", "-cf", "-", "."],
                       capture_output=True, text=True, env=env.env(), timeout=60)
    check("D", p.returncode == 0, f"site positive control: extract ok ({p.stderr.strip()!r})"); n += 1
    find = subprocess.run(["find", www, "-mindepth", "1", "-printf", "%P\t%U\t%G\t%m\t%y\n"], capture_output=True, text=True).stdout
    meta = open(dest + "-meta.tsv").read()
    check("D", sorted(meta.splitlines()) == sorted(find.splitlines()) and len(find.splitlines()) == 9,
          f"site-meta.tsv is exactly what find -printf prints ({len(find.splitlines())} paths, want 9)"); n += 1
    links = sorted(open(dest + "-links.tsv").read().splitlines())
    check("D", links == ["link-same-dir\tplain.txt", "link-to-dir\tsub/deeper", "sub/link-up\t../plain.txt"], f"site-links.tsv: {links}"); n += 1
    files_ok = all(open(os.path.join(dest, r), "rb").read() == open(os.path.join(www, r), "rb").read()
                   for r in ("plain.txt", "sub/bin.dat", "sub/deeper/conf"))
    check("D", files_ok and not any(os.path.islink(x) for x in snapshot(dest)), "site files byte-identical, no symlink on the host"); n += 1
    # the manifest generator: a FIFO fails fast (it used to block in open())
    script = manifest_script()
    check("D", script is not None, "manifest generator found in vh-backup-export"); n += 1
    if script:
        mroot = os.path.join(env.t, "mroot")
        os.makedirs(os.path.join(mroot, "site"))
        with open(os.path.join(mroot, "site", "a"), "w") as f:
            f.write("a")
        os.symlink("a", os.path.join(mroot, "site", "l"))
        good = subprocess.run([sys.executable, "-I", "-c", script, mroot, "h", "v", "d", "s"], capture_output=True, text=True, timeout=20)
        m = json.load(open(os.path.join(mroot, "manifest.json"))) if good.returncode == 0 else {}
        check("D", good.returncode == 0 and set(m.get("files", {})) == {"site/a", "site/l"}, f"manifest: regular file and symlink listed ({good.stderr.strip()!r})"); n += 1
        os.remove(os.path.join(mroot, "manifest.json"))
        os.mkfifo(os.path.join(mroot, "site", "pipe"))
        try:
            bad = subprocess.run([sys.executable, "-I", "-c", script, mroot, "h", "v", "d", "s"], capture_output=True, text=True, timeout=20)
            check("D", bad.returncode != 0 and "not a regular file" in bad.stderr, f"manifest: a FIFO fails, named ({bad.stderr.strip()[-100:]!r})"); n += 1
        except subprocess.TimeoutExpired:
            check("D", False, "manifest: a FIFO blocked the generator (timeout)"); n += 1
    # ct_running and the other container checks: exact names, not incus's prefix filter
    s = open(EXPORT).read()
    fn = re.search(r"^ct_running\(\) \{.*\}$", s, re.M)
    check("D", fn is not None, "ct_running found in vh-backup-export"); n += 1
    if fn:
        def running(name, live):
            r = subprocess.run(["bash", "-c", fn.group(0) + '\nct_running "$1"', "x", name], env=env.env(FAKE_RUNNING=live))
            return r.returncode == 0
        check("D", running("www", "www"), "ct_running www: www running -> yes"); n += 1
        check("D", not running("www", "www2"), "ct_running www: only www2 running (a prefix sibling) -> no"); n += 1
        check("D", not running("ww", "www"), "ct_running ww: only www running -> no"); n += 1
        check("D", running("www", "www2 www"), "ct_running www: www2 and www running -> yes"); n += 1
    return n


def main():
    if shutil.which("bwrap") is None:
        print("FAIL  bwrap not installed: the fake container needs it (apt install bubblewrap)")
        return 1
    env = Env()
    try:
        want = {"A": section_a(env), "B": section_b(env), "C": section_c(env), "D": section_d(env)}
    finally:
        shutil.rmtree(env.t, ignore_errors=True)
    expected = {"A": 25, "B": 20, "C": 8, "D": 21}
    for s, w in expected.items():
        check("count", SECTION.get(s, 0) == w == want[s], f"section {s}: {SECTION.get(s, 0)} checks ran, {w} expected")
    print(f"{N - F} passed, {F} failed")
    return 1 if F else 0


if __name__ == "__main__":
    sys.exit(main())
