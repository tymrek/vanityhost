echo; echo "--- Web (www) ---"
incus exec --mode=non-interactive @@{ct_www} -- tail -n @@{ac_web_tail} @@{caddy_access_log} 2>/dev/null |
  jq -r --argjson s "$SINCE" 'def c: tostring | gsub("[\u0000-\u001f\u007f-\u009f]"; "?"); select(.ts >= $s) | [(.request.remote_ip|c), (.status|tostring), (.request.uri|c)] | @tsv' > "$T/web"
total=$(wc -l < "$T/web")
echo "requests: $total   (~$(( total / M ))/min)"
echo "status codes:";   cut -f2 "$T/web" | sort | uniq -c | sort -rn | head -6
echo "top client IPs:"; cut -f1 "$T/web" | sort | uniq -c | sort -rn | head -5
echo "top 404 paths:";  awk -F'\t' '$2=="404"{print $3}' "$T/web" | sort | uniq -c | sort -rn | head -5
