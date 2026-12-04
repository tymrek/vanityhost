echo; echo "--- Honeypot (.@@{honey_public_octet}) ---"
incus exec --mode=non-interactive @@{ct_honey} -- tail -n @@{ac_honey_tail} @@{opencanary_log} 2>/dev/null |
  jq -r --arg s "$(date -u -d "$M min ago" '+%Y-%m-%d %H:%M:%S')" 'def c: tostring | gsub("[\u0000-\u001f\u007f-\u009f]"; "?"); select(.utc_time >= $s and .logtype != 1001) | [(.src_host|c), (.dst_port|tostring)] | @tsv' > "$T/hp" 2>/dev/null
echo "events: $(wc -l < "$T/hp")"
echo "top sources:"; cut -f1 "$T/hp" | sort | uniq -c | sort -rn | head -5
