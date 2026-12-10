#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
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
mark
for r in $(containers); do
  [[ $r == logmon ]] && continue
  c=$(ctname "$r")
  [[ $(ct "$r" hostname) == "$c" ]] && ok "$r: hostname $c" || bad "$r: hostname $(ct "$r" hostname), not $c"
  allow='^$'                                  # strips nothing
  [[ $r == honey || $r == canary ]] && allow=$ALLOWED
  # names and contents an attacker in the container can read (the decoys' software dir
  # excluded). The scan ends with a sentinel and must have listed /etc: an empty result from
  # a scan that didn't run is a FAIL, not "nothing found"
  scan=$(ct "$r" sh -c "
    { hostname; cat /etc/hostname /etc/hosts /proc/self/mountinfo 2>/dev/null;
      find /etc /usr/local /srv /root /var/spool/rsyslog /var/lib/bind -xdev 2>/dev/null;
      grep -rIiE '$WORDS' /etc /usr/local /srv /root /var/lib/bind 2>/dev/null; } |
    grep -v '^$VH_HONEY_INSTALL_DIR'; echo VH-SCAN-END" 2>/dev/null)
  if [[ $(tail -n 1 <<<"$scan") != VH-SCAN-END ]] || ! grep -qx /etc/hostname <<<"$scan"; then
    bad "$r: the scan didn't run (no sentinel, or /etc not listed)"
    continue
  fi
  hits=$(sed -E "s/($allow)//gI" <<<"$scan" | grep -iE "$WORDS" | head -n 3)
  [[ -z $hits ]] && ok "$r: nothing readable names a role or the product ($(wc -l <<<"$scan") lines scanned)" ||
    bad "$r gives itself away: $(tr '\n' ' ' <<<"$hits" | cut -c1-200)"
done
expect "$((2 * ($(wc -w <<<"$VH_ROLES") - 1)))" "hostname and scan in every container but logmon"
if on canary; then
  nb=$(ct canary testparm -s --parameter-name='netbios name' 2>/dev/null)
  [[ ${nb^^} == "${VH_CANARY_SMB_NETBIOS_NAME^^}" ]] && ok "canary: NetBIOS name $nb (drawn)" || bad "canary: NetBIOS name '$nb'"
fi
done_
