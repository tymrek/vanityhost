#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# shellcheck disable=SC2015  # "A && ok || bad": ok always succeeds
# 65-roles: the checks every role manifest implies (docs/design/role-template.md §2.5), for the
# enabled roles in $RENDER/roles-check.json (lib/render.py writes it from roles/*/manifest.toml):
#   always       the default Incus profile never nests (security.nesting unset or false); no
#                running container but the decoys listens on a database port beyond loopback
#   per container rsyslog with NoNewPrivs 1 (zzzz-sandbox.conf); systemd-resolved masked and a static /etc/resolv.conf (eth0's bridge address);
#                nesting as declared (unset/false unless nesting.enabled; reported if on);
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
# shellcheck source=lib/resolver_check.sh
. "${VH_ROOT:-$(dirname "$0")/../..}/lib/resolver_check.sh"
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
    # END comes from inside the container and only after ss succeeded: an empty listener list
    # (a hardened container listening on nothing) is a pass, a failed ss is not
    out=$(incus exec "$c" -- sh -c 'ss -Hltn && echo END' 2>/dev/null || true)
    if [[ $out != *END ]]; then hits+=" $c(ss didn't run)"; continue; fi
    n=$((n + 1))
    h=$(awk '{print $4}' <<<"${out%END}" | grep -vE '^(127\.|\[::1\])' | grep -E ":($DBPORTS)$" | tr '\n' ' ' || true)
    [[ -n $h ]] && hits+=" $c:$h"
  done
  [[ -z $hits && $n -gt 0 ]] && ok "no database port beyond loopback in $n running container(s) (decoys excepted)" ||
    bad "a database port on a non-loopback address, or a container not checked:$hits"
fi
expect 1 "database ports"

# one line per check to run: KIND US ROLE US CONTAINER US ARGS... (US = \x1f, the unit separator:
# not IFS whitespace, so an empty field stays a field; a tab would collapse with its neighbour)
plan=$(python3 -I -B - "$J" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
for m in d["roles"]:
    n = m["name"]
    for u in m["units"]:   # one per container, each with its own sections (lib/roles.py units())
        ct, ns, net = u["ct"], u["nesting"], u["network"]
        def row(*a):
            print("\x1f".join([a[0], n, ct] + [str(x) for x in a[1:]]))
        row("nesting", "1" if ns["enabled"] else "0", ns.get("runtime", ""))
        row("resolver", "1" if net["egress"]["allow_dns_host"] else "0")
        row("rsyslognnp")
        decoy_ports = [str(p["port"]) for p in net["ports"]["listen"] if m["kind"] == "decoy"]
        row("dbport", ",".join(decoy_ports))
        if u["database"]["mode"] == "socket-server":
            row("dbsocket", u["database"]["socket"], {"postgresql": 5432, "mariadb": 3306}[u["database"]["engine"]])
        for p in net["ports"]["listen"]:
            if not p["optional"] and p["port"]:
                row("listen", p["proto"], p["port"])
        for x in u["verify_units"]:
            row("unit", x)
        for x in u["mask_units"]:
            row("mask", x)
        for k in ("memory", "cpu", "processes"):
            v = u["limits"][k]
            if v:
                row("limit", k, v)
        for a in u["accounts"]:
            if not a["name"].startswith("config:") and not a["when_config"] and a["home"]:
                row("account", a["name"], a["home"], a["shell"])
        if u["sandbox"]["systemd_profile"] == "strict" and u["verify_units"]:
            row("sandbox", u["verify_units"][0])
    if m["selftest"]["passive_script"]:
        print("\x1f".join(["script", n, "", m["selftest"]["passive_script"]]))
PY
) || { bad "can't read $J"; done_; }

if [[ -z $plan ]]; then
  skip "no role is migrated into roles/<name>/manifest.toml yet (the six roles are checked by 10-60)"
  done_
fi

# counted before the loop: a row the loop never reached is a missing check, not one fewer expected
want=$(grep -c . <<<"$plan")
mark
while IFS=$'\x1f' read -r kind role c a b c_ <&3; do   # fd 3: incus exec reads stdin
  case $kind in
    nesting)
      v=$(incus config get "$c" security.nesting 2>/dev/null)
      if [[ $a == 1 ]]; then [[ $v == true ]] && ok "$c: nested runtime $b (declared: nesting.enabled)" || bad "$c: nesting declared but security.nesting=${v:-unset}"
      else [[ -z $v || $v == false ]] && ok "$c: not nested" || bad "$c: security.nesting=$v but the manifest doesn't declare nesting"; fi ;;
    rsyslognnp)
      pid=$(incus exec "$c" -- systemctl show -p MainPID --value rsyslog.service 2>/dev/null)
      # shellcheck disable=SC2016  # awk's $2
      nnp=$(incus exec "$c" -- awk '/^NoNewPrivs:/ {print $2}' "/proc/${pid:-0}/status" 2>/dev/null)
      [[ ${pid:-0} != 0 && $nnp == 1 ]] && ok "$c: rsyslog runs with NoNewPrivs 1" || bad "$c: rsyslog pid '${pid:-?}' NoNewPrivs '${nnp:-?}' (2026-12-11 drop-in)" ;;
    resolver)
      # 2026-12-11: no systemd-resolved, a static resolv.conf naming eth0's bridge address
      # (when allow_dns_host = true) or zero nameserver lines (when allow_dns_host = false)
      net=$(incus query "/1.0/instances/$c" 2>/dev/null | python3 -I -c 'import json,sys; print(json.load(sys.stdin)["expanded_devices"]["eth0"]["network"])' 2>/dev/null || true)
      ns=$(incus network get "${net:-none}" ipv4.address 2>/dev/null | cut -d/ -f1)
      # shellcheck disable=SC2016  # awk $5 inside single quotes runs in container
      r=$(incus exec "$c" -- sh -c 'systemctl is-enabled systemd-resolved.service; systemctl is-active systemd-resolved.service; [ -L /etc/resolv.conf ] && echo symlink || echo file; ss -Hlntu | awk '\''$5 ~ /:53$/ {c++} END {print c+0}'\''' 2>/dev/null | tr '\n' ' ')
      rconf=$(incus exec "$c" -- cat /etc/resolv.conf 2>/dev/null || printf '__MISSING__')
      if [[ $r == "masked inactive file 0 " && $rconf != "__MISSING__" ]] && check_resolv_conf "$a" "$ns" "$rconf"; then
        ok "$c: systemd-resolved masked, /etc/resolv.conf static ($( [[ $a == 1 ]] && echo "nameserver $ns, $net" || echo "no nameserver: allow_dns_host false")), no :53 listener"
      else
        bad "$c: resolver not as required: state='$r' allow_dns=$a ns='${ns:-?}'"
      fi ;;
    dbport)
      out=$(incus exec "$c" -- sh -c 'ss -Hltn && echo END' 2>/dev/null || true)
      if [[ $out != *END ]]; then bad "$c: ss didn't run"; continue; fi
      hit=$(awk '{print $4}' <<<"${out%END}" | grep -vE '^(127\.|\[::1\])' | grep -E ':(5432|3306|6379|27017)$' |
            grep -vE ":(${a//,/|})$" || true)
      [[ -z $a ]] && hit=$(awk '{print $4}' <<<"${out%END}" | grep -vE '^(127\.|\[::1\])' | grep -E ':(5432|3306|6379|27017)$' || true)
      [[ -z $hit ]] && ok "$c: no database port beyond loopback" || bad "$c: a database port on a non-loopback address: $hit (§0 rule 1)" ;;
    dbsocket)
      x=$(incus exec "$c" -- sh -c 'ss -Hlx && echo END' 2>/dev/null || true)
      [[ $x == *END ]] || { bad "$c: ss -Hlx didn't run"; continue; }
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
      if [[ $a == memory ]]; then
        cg=$(cat "/sys/fs/cgroup/lxc.payload.$c/memory.max" 2>/dev/null || true)
        want_b=$(python3 -I -c '
import re, sys
m = re.fullmatch(r"(\d+)\s*([KMGTP]i?B|[KMGTP]?B)?", sys.argv[1].strip())
if not m: sys.exit(1)
u = {"": 1, "B": 1, "KB": 1000, "MB": 1000**2, "GB": 1000**3, "TB": 1000**4,
     "KiB": 1024, "MiB": 1024**2, "GiB": 1024**3, "TiB": 1024**4}[m.group(2) or ""]
print(int(m.group(1)) * u)
' "$b" 2>/dev/null || true)
        [[ $v == "$b" && -n $want_b && $cg == "$want_b" ]] &&
          ok "$c: limits.memory = $b (cgroup memory.max = $cg)" ||
          bad "$c: limits.memory = ${v:-unset}, cgroup memory.max = ${cg:-missing}, want $b (${want_b:-?})"
      else
        [[ $v == "$b" ]] && ok "$c: limits.$a = $b" || bad "$c: limits.$a = ${v:-unset}, the manifest says $b"
      fi ;;
    account)
      e=$(incus exec "$c" -- getent passwd "$a" 2>/dev/null | cut -d: -f6,7)
      [[ $e == "$b:$c_" ]] && ok "$c: account $a ($b, $c_)" || bad "$c: account $a is '${e:-missing}', the manifest says $b:$c_" ;;
    sandbox)
      # systemd's view and the process's own: the image's lxc generator turns NoNewPrivileges off
      # for every service (zzz-lxc-service.conf); render's zzzz-sandbox.conf puts it back
      s=$(incus exec "$c" -- systemctl show -p NoNewPrivileges -p ProtectSystem "$a" 2>/dev/null | sort | tr '\n' ' ')
      pid=$(incus exec "$c" -- systemctl show -p MainPID --value "$a" 2>/dev/null)
      # shellcheck disable=SC2016  # awk's $2, not the shell's
      nnp=$(incus exec "$c" -- awk '/^NoNewPrivs:/ {print $2}' "/proc/${pid:-0}/status" 2>/dev/null)
      [[ $s == "NoNewPrivileges=yes ProtectSystem=strict " && $nnp == 1 ]] && ok "$c: $a sandboxed (NoNewPrivileges in effect, pid $pid; ProtectSystem=strict)" ||
        bad "$c: $a not sandboxed as declared (strict): $s, the process's NoNewPrivs=${nnp:-?}" ;;
    script)
      if bash "${VH_ROOT:-$(dirname "$0")/../..}/$a"; then ok "$role: $a passed"; else bad "$role: $a failed"; fi ;;
    *) bad "65-roles: unknown check $kind" ;;
  esac
done 3<<<"$plan"
expect "$want" "role manifest checks"
done_
