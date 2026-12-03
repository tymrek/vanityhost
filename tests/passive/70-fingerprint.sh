#!/usr/bin/env bash
# shellcheck disable=SC2015  # "A && ok || bad": ok always succeeds
# 70-fingerprint: a generated ("neutral") install gives nothing away to someone inside a
# container: hostnames are the drawn names; no file they can read names a role or the
# product (honey, canary, logmon, vanityhost). logmon (the trust anchor) is not checked; the
# two decoys may name their own software (OpenCanary). The outside view (banners, headers,
# TLS) is checked from outside, by lab/test-new-config.sh. A hand-written config (no
# [generated]) shows role names by design: skipped.
# shellcheck source=tests/lib.sh
. "$(dirname "$0")/../lib.sh"
if [[ -z ${VH_GENERATED_BY:-} ]]; then
  skip "not a generated config (tools/new-config): role names are visible by design"
  done_
fi
WORDS='honey|canary|logmon|vanityhost'
ALLOWED='opencanaryd?|honeycreds'          # the decoys' own software and its keys
[[ $(hostname) == "$VH_HOST_HOSTNAME" ]] && ok "host is called $VH_HOST_HOSTNAME" || bad "host is called $(hostname)"
for r in $(containers); do
  [[ $r == logmon ]] && continue
  c=$(ctname "$r")
  [[ $(ct "$r" hostname) == "$c" ]] && ok "$r: hostname $c" || bad "$r: hostname $(ct "$r" hostname), not $c"
  allow='^$'                                  # strips nothing
  [[ $r == honey || $r == canary ]] && allow=$ALLOWED
  # names and contents an attacker in the container can read (the decoys' software dir excluded)
  hits=$(ct "$r" sh -c "
    { hostname; cat /etc/hostname /etc/hosts /proc/self/mountinfo 2>/dev/null;
      find /etc /usr/local /srv /root /var/spool/rsyslog /var/lib/bind -xdev 2>/dev/null;
      grep -rIiE '$WORDS' /etc /usr/local /srv /root /var/lib/bind 2>/dev/null; } |
    grep -v '^$VH_HONEY_INSTALL_DIR'" | sed -E "s/($allow)//gI" | grep -iE "$WORDS" | head -n 3)
  [[ -z $hits ]] && ok "$r: nothing readable names a role or the product" ||
    bad "$r gives itself away: $(tr '\n' ' ' <<<"$hits" | cut -c1-200)"
done
if on canary; then
  nb=$(ct canary testparm -s --parameter-name='netbios name' 2>/dev/null)
  [[ ${nb^^} == "${VH_CANARY_SMB_NETBIOS_NAME^^}" ]] && ok "canary: NetBIOS name $nb (drawn)" || bad "canary: NetBIOS name '$nb'"
fi
done_
