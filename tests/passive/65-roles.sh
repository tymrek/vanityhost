#!/usr/bin/env bash
# shellcheck disable=SC2015  # "A && ok || bad": ok always succeeds
# 65-roles: the checks every role manifest implies (docs/design/role-template.md §2.5), for the
# enabled roles in $RENDER/roles-check.json (lib/render.py writes it from roles/*/manifest.toml):
#   always       the default Incus profile never nests (security.nesting unset or false); no
#                running container but the decoys listens on a database port beyond loopback
#   per container nesting as declared (unset/false unless nesting.enabled; reported if on);
#                no database port on a non-loopback address (a decoy's declared port excepted),
#                and for a socket server its Unix socket listening and no TCP listener at all;
#                every non-optional ports.listen port listening; verify_units active,
#                mask_units masked; limits.* as Incus has them; every [[accounts]] entry with
#                its home and shell; for systemd_profile "strict" the first verify unit has
#                NoNewPrivileges=yes and ProtectSystem=strict
#   per role     its own selftest.passive_script
# Roles still hard-coded (not yet migrated into roles/<name>/) are checked by 10-60 as before.
# shellcheck source=tests/lib.sh
. "$(dirname "$0")/../lib.sh"
J=${RENDER:?}/roles-check.json
[[ -f $J ]] || { bad "no $J (render older than lib/roles.py?)"; done_; }

mark
# unset prints an empty line; the "rc=" suffix proves incus answered at all
n=$(incus profile get default security.nesting 2>/dev/null; echo "rc=$?")
n=${n//$'\n'/ }
[[ $n == 'rc=0' || $n == ' rc=0' || $n == 'false rc=0' ]] && ok "the default profile doesn't nest (security.nesting ${n% rc=0})" ||
  bad "the default profile: security.nesting / incus answer '$n': nesting is per role, never on the default profile"
expect 1 "default profile"

# policy (2026-12-10): databases live inside their role's container on a Unix socket; no running
# container (migrated or not) listens on a database port beyond loopback. The decoys (honey,
# canary) are excepted: a fake database port is their job.
DBPORTS='5432|3306|6379|27017|11211|9200|5984|1433|1521|9042'
skip=" $(ctname honey 2>/dev/null) $(ctname canary 2>/dev/null) "
mapfile -t running < <(incus list -c ns -f csv 2>/dev/null | awk -F, '$2 == "RUNNING" {print $1}')
mark
if [[ ${#running[@]} -eq 0 ]]; then bad "no running container listed: the database-port check would prove nothing"
else
  n=0 hits=""
  for c in "${running[@]}"; do
    [[ $skip == *" $c "* ]] && continue
    out=$(incus exec "$c" -- ss -Hltn 2>/dev/null; echo "END")
    if [[ $out != *END || ${out%END} == "" ]]; then hits+=" $c(ss failed or no TCP listener at all)"; continue; fi
    n=$((n + 1))
    h=$(awk '{print $4}' <<<"${out%END}" | grep -vE '^(127\.|\[::1\])' | grep -E ":($DBPORTS)$" | tr '\n' ' ' || true)
    [[ -n $h ]] && hits+=" $c:$h"
  done
  [[ -z $hits && $n -gt 0 ]] && ok "no database port beyond loopback in $n running container(s) (decoys excepted)" ||
    bad "a database port on a non-loopback address, or a container not checked:$hits"
fi
expect 1 "database ports"

# one line per check to run: KIND<TAB>ROLE<TAB>CONTAINER-ROLE-KEY<TAB>SUFFIX<TAB>ARGS...
plan=$(python3 -I -B - "$J" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
for m in d["roles"]:
    n = m["name"]
    cts = [(m["container"], "")] if m.get("container") else [(c, c["suffix"]) for c in m["containers"]]
    ns = m["nesting"]
    for c, sfx in cts:
        def row(*a):
            print("\t".join([a[0], n, sfx] + [str(x) for x in a[1:]]))
        row("nesting", "1" if ns["enabled"] else "0", ns.get("runtime", ""))
        decoy_ports = [str(p["port"]) for p in m["network"]["ports"]["listen"] if m["kind"] == "decoy"]
        row("dbport", ",".join(decoy_ports))
        if m["database"]["mode"] == "socket-server":
            row("dbsocket", m["database"]["socket"], {"postgresql": 5432, "mariadb": 3306}[m["database"]["engine"]])
        for p in m["network"]["ports"]["listen"]:
            if not p["optional"] and p["port"]:
                row("listen", p["proto"], p["port"])
        for u in c["verify_units"]:
            row("unit", u)
        for u in c["mask_units"]:
            row("mask", u)
        for k in ("memory", "cpu", "processes"):
            v = c["limits"][k]
            if v:
                row("limit", k, v)
        for a in m["accounts"]:
            if not a["name"].startswith("config:") and not a["when_config"] and a["home"]:
                row("account", a["name"], a["home"], a["shell"])
        if m["sandbox"]["systemd_profile"] == "strict" and c["verify_units"]:
            row("sandbox", c["verify_units"][0])
    if m["selftest"]["passive_script"]:
        print("\t".join(["script", n, "", m["selftest"]["passive_script"]]))
PY
) || { bad "can't read $J"; done_; }

if [[ -z $plan ]]; then
  skip "no role is migrated into roles/<name>/manifest.toml yet (the six roles are checked by 10-60)"
  done_
fi

cname() { local c; c=$(ctname "$1"); [[ -n $2 ]] && c="$c-$2"; echo "$c"; }
want=0
mark
while IFS=$'\t' read -r kind role sfx a b c_; do
  c=$(cname "$role" "$sfx")
  want=$((want + 1))
  case $kind in
    nesting)
      v=$(incus config get "$c" security.nesting 2>/dev/null)
      if [[ $a == 1 ]]; then [[ $v == true ]] && ok "$c: nested runtime $b (declared: nesting.enabled)" || bad "$c: nesting declared but security.nesting=${v:-unset}"
      else [[ -z $v || $v == false ]] && ok "$c: not nested" || bad "$c: security.nesting=$v but the manifest doesn't declare nesting"; fi ;;
    dbport)
      out=$(incus exec "$c" -- ss -Hltn 2>/dev/null; echo "END")
      if [[ $out != *END ]]; then bad "$c: ss didn't run"; continue; fi
      hit=$(awk '{print $4}' <<<"${out%END}" | grep -vE '^(127\.|\[::1\])' | grep -E ':(5432|3306|6379|27017)$' |
            grep -vE ":(${a//,/|})$" || true)
      [[ -z $a ]] && hit=$(awk '{print $4}' <<<"${out%END}" | grep -vE '^(127\.|\[::1\])' | grep -E ':(5432|3306|6379|27017)$' || true)
      [[ -z $hit ]] && ok "$c: no database port beyond loopback" || bad "$c: a database port on a non-loopback address: $hit (§0 rule 1)" ;;
    dbsocket)
      x=$(incus exec "$c" -- ss -Hlx 2>/dev/null; echo END)
      t=$(incus exec "$c" -- ss -Hltn 2>/dev/null | awk '{print $4}' | grep -E ":$b$" || true)
      [[ $x == *"$a"* && -z $t ]] && ok "$c: the database listens on its Unix socket $a only" ||
        bad "$c: database socket $a $( [[ $x == *"$a"* ]] && echo present || echo missing ), TCP :$b ${t:-none}" ;;
    listen)
      o=$(incus exec "$c" -- ss -Hln"${a:0:1}" 2>/dev/null | awk '{print $4}' | grep -cE ":$b$" || true)
      [[ $o -ge 1 ]] && ok "$c: $a/$b listening" || bad "$c: $a/$b not listening (network.ports.listen)" ;;
    unit)
      incus exec "$c" -- systemctl is-active -q "$a" && ok "$c: $a active" || bad "$c: $a not active (container.verify_units)" ;;
    mask)
      [[ $(incus exec "$c" -- systemctl is-enabled "$a" 2>/dev/null) == masked ]] && ok "$c: $a masked" || bad "$c: $a not masked (container.mask_units)" ;;
    limit)
      v=$(incus config get "$c" "limits.$a" 2>/dev/null)
      [[ $v == "$b" ]] && ok "$c: limits.$a = $b" || bad "$c: limits.$a = ${v:-unset}, the manifest says $b" ;;
    account)
      e=$(incus exec "$c" -- getent passwd "$a" 2>/dev/null | cut -d: -f6,7)
      [[ $e == "$b:$c_" ]] && ok "$c: account $a ($b, $c_)" || bad "$c: account $a is '${e:-missing}', the manifest says $b:$c_" ;;
    sandbox)
      s=$(incus exec "$c" -- systemctl show -p NoNewPrivileges -p ProtectSystem "$a" 2>/dev/null | sort | tr '\n' ' ')
      [[ $s == "NoNewPrivileges=yes ProtectSystem=strict " ]] && ok "$c: $a sandboxed (NoNewPrivileges, ProtectSystem=strict)" ||
        bad "$c: $a not sandboxed as declared (strict): $s" ;;
    script)
      if bash "${VH_ROOT:-$(dirname "$0")/../..}/$a"; then ok "$role: $a passed"; else bad "$role: $a failed"; fi ;;
    *) bad "65-roles: unknown check $kind" ;;
  esac
done <<<"$plan"
expect "$want" "role manifest checks"
done_
