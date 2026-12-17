#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# restore.sh: put a backup (vh-backup restore --to DIR) back on a host (docs/design/backup.md
# §6; the operator's steps: docs/sysop.md#restore). Not a numbered phase: install.sh never
# runs it.
#
# usage: phases/restore.sh [-c CONFIG] files --from DIR [--force]     (as root)
#        phases/restore.sh [-c CONFIG] apply --from DIR [--force]
#   DIR       what `vh-backup restore --to DIR [--secrets IDENTITY]` wrote: manifest.json,
#             config/, site/, site-meta.tsv, dns/, defcon/, and with --secrets, secrets/<part>/.
#             The manifest is checked again (every sha256) before anything is used.
#   files     BEFORE install.sh, on the fresh Debian: config/files/* (the config copy, the
#             WireGuard conf, the authorized-keys and recipients files) and secrets/host/*
#             (the WireGuard private key, the ZNC and honey secrets) to their paths (0600 root
#             for secrets, 0644 for the rest). An existing file that differs is refused
#             unless --force. The pinned defcon binary is not in the backup: copy it from
#             ~/cluster_docs (or build it) to [defcon].binary_file.
#   apply     AFTER install.sh (every phase ok), into the containers:
#               site/ -> www's web_root, owners and modes from site-meta.tsv, symlinks from
#                 site-links.tsv recreated inside www (refused if web_root holds something
#                 else, unless --force: then replaced);
#               secrets/www -> Caddy's data (ACME account, certificates, local CA): caddy
#                 restarted;
#               dns/ -> ns's zone, its serial raised to max(backup + 1, today's YYYYMMDD01,
#                 installed + 1), named-checkzone, rndc reload, served serial checked;
#               secrets/znc -> ZNC's live znc.conf and znc.pem (0600 znc:znc), znc restarted;
#               secrets/logmon -> [secrets].alerts_file in logmon (0640 root:defcon), defcon
#                 restarted;
#               defcon/out -> [defcon].out_dir: files that aren't there yet (never overwrites).
#               roles/ and secrets/<role> -> each manifest role's backup paths (owner, group,
#                 mode as exported) and database (its restore_command), services stopped
#                 around it (vh-backup-roles restore; backup-roles.json from this config).
#             Without secrets/ (a DEFCON 1 rebuild with new keys) the secret parts are skipped
#             and said so.
#   --force   overwrite what the checks above refuse
# What a container sent is never resolved on this host (docs/security.md#backup-trust-boundary):
# a symlink under secrets/www, secrets/znc or secrets/logmon (a container's own tar, sealed as
# it came) fails the restore of that part, --force or not.
# Idempotent: a second run with the same DIR changes nothing. Run 10-selftest afterwards.
# Exit: 0 ok · 1 failed or refused · 2 usage or config error.

PHASE=restore
FROM="" FORCE=0 ARGS=()
while [[ $# -gt 0 ]]; do
  case $1 in
    --from) [[ $# -ge 2 ]] || { echo "restore: --from DIR" >&2; exit 2; }; FROM=$2; shift 2 ;;
    --force) FORCE=1; shift ;;
    *) ARGS+=("$1"); shift ;;
  esac
done
# shellcheck source=phases/lib.sh
. "$(dirname -- "${BASH_SOURCE[0]}")/lib.sh"
# shellcheck source=phases/ct.sh
. "$(dirname -- "${BASH_SOURCE[0]}")/ct.sh"
phase_init "${ARGS[@]}"
[[ $ACTION == files || $ACTION == apply ]] || { echo "restore: action files or apply" >&2; exit 2; }
[[ -n $FROM && -f $FROM/manifest.json ]] || { echo "restore: --from DIR with a manifest.json" >&2; exit 2; }
FROM=$(cd -- "$FROM" && pwd)
SEC=$FROM/secrets
has_role() { [[ " $VH_ROLES " == *" $1 "* ]]; }
# no_links DIR: fail if DIR holds a symlink. secrets/<part> is a container's own tar (sealed as
# it came, extracted by vh-backup restore): a link there could make this host read and push its
# own files (a link to /etc/shadow) into the container.
no_links() {
  local l
  l=$(find "$1" -type l -print -quit 2>/dev/null) || fail "$1: can't be searched"
  [[ -z $l ]] || fail "$l: a symlink in the backup's ${1#"$FROM"/} (the container chose it): refusing to read through it"
}

verify_manifest() {
  python3 -I - "$FROM" <<'PY' || fail "$FROM doesn't match its manifest: not used"
import hashlib, json, os, sys
root = sys.argv[1]
m = json.load(open(os.path.join(root, "manifest.json")))
if m.get("format") != 1:
    sys.exit("unknown manifest format")
for rel, meta in m["files"].items():
    p = os.path.join(root, rel)
    if "link" in meta:
        if os.readlink(p) != meta["link"]:
            sys.exit(f"{rel}: symlink differs")
        continue
    h = hashlib.sha256(open(p, "rb").read()).hexdigest()
    if h != meta["sha256"]:
        sys.exit(f"{rel}: sha256 differs")
print(f"{m['host']} {m['exported']} {len(m['files'])}")
PY
}

# ---------------------------------------------------------------------------
# files (before install.sh)
# ---------------------------------------------------------------------------
put_tree() { # SRCROOT MODE: every file under SRCROOT to /<its relative path>
  local root=$1 mode=$2 f rel n=0
  [[ -d $root ]] || return 0
  while IFS= read -r -d '' f; do
    rel=/${f#"$root"/}
    n=$((n + 1))
    if [[ -e $rel ]] && ! cmp -s "$f" "$rel" && [[ $FORCE -eq 0 ]]; then
      fail "$rel exists and differs from the backup's: refusing (--force to overwrite)"
    fi
    _install "$f" "$rel" "$mode" root root || true
  done < <(find "$root" -type f -print0 | sort -z)
  say "$root: $n file(s)"
}

do_files() {
  put_tree "$FROM/config/files" 0644
  if [[ -d $SEC/host ]]; then
    put_tree "$SEC/host" 0600
  else
    say "no $SEC/host (restored without --secrets): the WireGuard key and the other host secrets are NEW ones you create (DEFCON 1 rebuild)"
  fi
  say "next: the defcon binary to $VH_DEFCON_BINARY_FILE, then install.sh -c $CONFIG, then: $0 -c $CONFIG apply --from $FROM"
}

# ---------------------------------------------------------------------------
# apply (after install.sh)
# ---------------------------------------------------------------------------
restore_site() {
  local c=$VH_CT_WWW root=$VH_SITE_WEB_ROOT want have
  [[ -f $FROM/site-meta.tsv ]] || { say "no site in the backup (www wasn't a role there)"; return 0; }
  mkdir -p "$FROM/site"   # an empty web_root: restic may not bring back the empty directory
  # the comparison: owner, group, mode, type of every path, and every file's sha256
  # shellcheck disable=SC2016
  have=$(ct_x "$c" sh -c 'cd "$1" && { find . -mindepth 1 -printf "%P\t%U\t%G\t%m\t%y\n" | LC_ALL=C sort; find . -type f -print0 | LC_ALL=C sort -z | xargs -0 -r sha256sum; }' sh "$root" | sha256sum)
  want=$( { LC_ALL=C sort "$FROM/site-meta.tsv"; cd "$FROM/site" && find . -type f -print0 | LC_ALL=C sort -z | xargs -0 -r sha256sum; } | sha256sum)
  if [[ $have == "$want" ]]; then unchanged "$c:$root (the backup's content, owners and modes)"; return 0; fi
  if [[ -n $(ct_x "$c" find "$root" -mindepth 1 -maxdepth 1 -print -quit) ]]; then
    [[ $FORCE -eq 1 ]] || fail "$c:$root holds other content: refusing (--force replaces it)"
    ct_x "$c" find "$root" -mindepth 1 -delete
  fi
  # --no-overwrite-dir: web_root itself keeps the owner and mode 07-roles gave it (the
  # staging copy is 0750, the outbox's; site-meta.tsv has no entry for the root)
  tar -C "$FROM/site" --numeric-owner -cf - . | ct_x "$c" tar -C "$root" --no-same-owner --no-overwrite-dir -xf - || fail "copying site/ into $c failed"
  # symlinks: recorded by the export (vh-untar never creates them on the host), made inside www
  if [[ -s $FROM/site-links.tsv ]]; then
    # shellcheck disable=SC2016
    ct_x "$c" sh -c 'cd "$1" && while IFS="	" read -r p t; do
        [ -n "$p" ] || continue
        ln -sfn -- "$t" "$p" || exit 1
      done' sh "$root" < "$FROM/site-links.tsv" || fail "symlinks in $c:$root"
  fi
  # shellcheck disable=SC2016
  ct_x "$c" sh -c 'cd "$1" && while IFS="	" read -r p u g m t; do
      [ -n "$p" ] || continue
      if [ "$t" = l ]; then chown -h "$u:$g" "$p"; else chown "$u:$g" "$p" && chmod "$m" "$p"; fi
    done' sh "$root" < "$FROM/site-meta.tsv" || fail "owners and modes in $c:$root"
  changed "$c:$root from the backup ($(wc -l < "$FROM/site-meta.tsv") paths, owners and modes)"
}

restore_caddy() {
  local c=$VH_CT_WWW d=var/lib/caddy/.local/share/caddy want have
  [[ -d $SEC/www ]] && no_links "$SEC/www"
  [[ -d $SEC/www/$d ]] || { say "no Caddy data in $SEC/www: Caddy keeps its own (new certificates)"; return 0; }
  # compared: the CA (pki/) and the ACME accounts (acme/), what makes Caddy's identity. Its
  # certificates/ it renews by itself (the lab's internal ones every few hours): not compared
  want=$(cd "$SEC/www/$d" && find . -type f \( -path './pki/*' -o -path './acme/*' \) -print0 | LC_ALL=C sort -z | xargs -0 -r sha256sum | sha256sum)
  # shellcheck disable=SC2016
  have=$(ct_x "$c" sh -c 'cd "/$1" 2>/dev/null && find . -type f \( -path "./pki/*" -o -path "./acme/*" \) -print0 | LC_ALL=C sort -z | xargs -0 -r sha256sum' sh "$d" | sha256sum)
  if [[ $have == "$want" ]]; then unchanged "$c:/$d (the backup's CA and ACME accounts)"; return 0; fi
  ct_x "$c" systemctl stop caddy.service
  ct_x "$c" rm -rf "/$d"
  tar -C "$SEC/www" -cf - "$d" | ct_x "$c" tar -C / --no-same-owner -xf - || fail "copying Caddy's data into $c failed"
  ct_x "$c" chown -R caddy:caddy /var/lib/caddy/.local
  ct_x "$c" chmod -R go-rwx "/$d"
  ct_x "$c" systemctl start caddy.service || fail "$c: caddy doesn't start with the restored data"
  changed "$c:/$d from the backup (ACME account, certificates, local CA); caddy restarted"
}

restore_zone() {
  local c=$VH_CT_NS domain=$VH_SITE_DOMAIN zone src r want have i
  zone=/var/lib/bind/db.$domain
  src=$FROM/dns/db.$domain
  [[ -f $src ]] || { say "no dns/db.$domain in the backup"; return 0; }
  ct_x "$c" cat "$zone" > "$WORK/zone.installed" 2>/dev/null || : > "$WORK/zone.installed"
  r=$(python3 -I - "$src" "$WORK/zone.installed" "$WORK/zone" "$(date -u +%Y%m%d)01" <<'PY'
import re, sys
backup, installed, out, today = sys.argv[1:5]
SER = re.compile(r"^(\s*)(\d{10})(\s*; serial.*)$", re.M)
b, i = open(backup).read(), open(installed).read()
mb, mi = SER.search(b), SER.search(i)
if not mb:
    sys.exit("the backup's zone has no serial line")
strip = lambda t: SER.sub(r"\1SERIAL\3", t)
if mi and strip(b) == strip(i) and int(mi.group(2)) >= int(mb.group(2)):
    print("same")
else:
    s = max(int(mb.group(2)) + 1, int(today), int(mi.group(2)) + 1 if mi else 0)
    open(out, "w").write(SER.sub(lambda m: f"{m.group(1)}{s}{m.group(3)}", b, count=1))
    print(s)
PY
) || fail "ns: can't work out the restored zone's serial"
  if [[ $r == same ]]; then unchanged "$c:$zone (the backup's zone, serial not below it)"; return 0; fi
  ct_install_src "$c" "$WORK/zone" "$zone" 0644 || true
  if ! ct_x "$c" named-checkzone "$domain" "$zone" > "$WORK/chk" 2>&1; then
    sed 's/^/    /' "$WORK/chk" >&2
    ct_restore "$c" "$zone"
    fail "ns: named-checkzone rejected the backup's zone: previous zone put back"
  fi
  ct_x "$c" rndc reload "$domain" >/dev/null
  changed "ns: rndc reload $domain (serial $r)"
  want=$r
  for ((i = 0; i < 10; i++)); do
    have=$(dig +short +time=2 +tries=1 @"$VH_ROLES_NS_BACKNET_IP" "$domain" SOA 2>/dev/null | awk '{print $3}')
    [[ $have == "$want" ]] && break
    sleep 1
  done
  [[ $have == "$want" ]] || fail "ns: named serves serial '${have:-none}', not the restored $want"
  say "ns: named serves the restored zone, serial $have"
}

restore_znc() {
  local c=$VH_CT_ZNC dir=${VH_ROLES_ZNC_DATADIR#/} f ch=0 uid gid
  [[ -d $SEC/znc ]] && no_links "$SEC/znc"
  [[ -d $SEC/znc/$dir ]] || { say "no ZNC data in $SEC/znc: ZNC keeps the config 07 installed"; return 0; }
  uid=$(ct_x "$c" id -u znc) gid=$(ct_x "$c" id -g znc)
  for f in configs/znc.conf znc.pem; do
    [[ -f $SEC/znc/$dir/$f ]] || continue
    if [[ $(ct_x "$c" sh -c "sha256sum < '/$dir/$f' 2>/dev/null" | cut -d' ' -f1) == "$(sha256sum < "$SEC/znc/$dir/$f" | cut -d' ' -f1)" ]]; then
      unchanged "$c:/$dir/$f (the backup's)"
      continue
    fi
    [[ $ch -eq 1 ]] || ct_x "$c" systemctl stop znc.service
    incus file push -q --uid "$uid" --gid "$gid" --mode 0600 "$SEC/znc/$dir/$f" "$c/$dir/$f" || fail "znc: push /$dir/$f"
    changed "$c:/$dir/$f from the backup (0600 znc:znc; not printed)"
    ch=1
  done
  if [[ $ch -eq 1 ]]; then
    ct_x "$c" systemctl start znc.service || fail "$c: znc doesn't start with the restored config"
    changed "$c: znc restarted"
  fi
}

restore_alerts() {
  local c=$VH_CT_LOGMON f=${VH_SECRETS_ALERTS_FILE#/}
  [[ -d $SEC/logmon ]] && no_links "$SEC/logmon"
  [[ -f $SEC/logmon/$f ]] || { say "no alerts file in $SEC/logmon: defcon keeps the one in logmon"; return 0; }
  if [[ $(ct_x "$c" sh -c "sha256sum < '/$f' 2>/dev/null" | cut -d' ' -f1) == "$(sha256sum < "$SEC/logmon/$f" | cut -d' ' -f1)" ]]; then
    unchanged "$c:/$f (the backup's)"
    return 0
  fi
  incus file push -q --uid 0 --gid "$(ct_x "$c" getent group defcon | cut -d: -f3)" --mode 0640 "$SEC/logmon/$f" "$c/$f" ||
    fail "logmon: push /$f"
  ct_x "$c" systemctl restart defcon.service || fail "$c: defcon doesn't restart"
  changed "$c:/$f from the backup (0640 root:defcon; not printed); defcon restarted"
}

restore_defcon_out() {
  local c=$VH_CT_LOGMON out=$VH_DEFCON_OUT_DIR f n=0
  [[ -d $FROM/defcon/out ]] || { say "no defcon/out in the backup"; return 0; }
  while IFS= read -r -d '' f <&3; do   # fd 3: incus exec consumes stdin
    [[ $f == heartbeat ]] && continue   # defcon's own, current one
    ct_x "$c" test -e "$out/$f" </dev/null && continue
    incus file push -q --create-dirs --uid "$(ct_x "$c" id -u defcon </dev/null)" --gid "$(ct_x "$c" id -g defcon </dev/null)" --mode 0640 \
      "$FROM/defcon/out/$f" "$c$out/$f" </dev/null || fail "logmon: push $out/$f"
    n=$((n + 1))
  done 3< <(cd "$FROM/defcon/out" && find . -type f -printf '%P\0' | sort -z)
  if [[ $n -gt 0 ]]; then changed "$c:$out: $n summary file(s) from the backup"
  else unchanged "$c:$out (every summary of the backup present)"; fi
}

# the manifest roles (backup-roles.json, rendered from this config): their files and database
restore_roles() {
  local spec=$RENDER/host/etc/vanityhost/backup-roles.json l sec=()
  [[ -d $SEC ]] && sec=("$SEC")
  [[ -f $spec ]] || { say "no backup-roles.json in the render ([backup].enabled = false?): manifest roles skipped"; return 0; }
  while IFS= read -r l; do
    case $l in
      "changed: "*) changed "${l#changed: }" ;;
      "unchanged: "*) unchanged "${l#unchanged: }" ;;
      FAILROLES) fail "the manifest roles' restore failed (see above)" ;;
      *) say "${l#note: }" ;;
    esac
  done < <(VH_BACKUP_ROLES=$spec python3 -I "$ROOT/templates/host/usr/local/sbin/vh-backup-roles" restore "$FROM" \
             "${sec[@]}" 2>&1 || echo "FAILROLES")
}

do_apply() {
  local st
  st=$(grep -E '^10-selftest ok' "$STATE_FILE" 2>/dev/null || true)
  [[ -n $st ]] || fail "install.sh hasn't completed here (no 10-selftest in $STATE_FILE): run it first"
  if [[ ! -d $SEC ]]; then
    say "no $SEC (restored without --secrets): Caddy, ZNC and the alerts keep what install.sh made"
  fi
  if has_role www; then restore_site; restore_caddy; fi
  if has_role ns; then restore_zone; fi
  if has_role znc; then restore_znc; fi
  restore_alerts
  restore_defcon_out
  restore_roles
  say "next: phases/10-selftest.sh -c $CONFIG apply; then shred $SEC"
}

read -r MHOST MTIME MFILES < <(verify_manifest) || exit 1
say "backup of $MHOST, exported $(date -u -d "@$MTIME" '+%Y-%m-%d %H:%M UTC'), $MFILES files: manifest verified"
[[ $MHOST == "$VH_HOST_HOSTNAME" ]] || say "NOTE: the backup is of host $MHOST; this config's host is $VH_HOST_HOSTNAME"
case $ACTION in
  files) do_files ;;
  apply) do_apply ;;
esac
say "done: $N_CHANGED changed, $N_UNCHANGED unchanged"
