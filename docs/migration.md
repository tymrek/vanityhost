# Migration

Skeleton guide for two migrations: (a) moving an existing website onto a vanityhost host,
and (b) moving a whole vanityhost install to new hardware. Sections backed by current code
describe what works today; unbuilt tooling and procedures are marked `TODO`. Automated
migration tooling is planned ([ROADMAP.md#later--site-migration-tool](ROADMAP.md#later--site-migration-tool)).

Placeholders in this document: `example.com`, old `/29` `198.51.100.216/29`, new `/29`
`203.0.113.216/29`.

Contents:
[Part A: Moving an existing site onto vanityhost](#part-a-moving-an-existing-site-onto-vanityhost) ·
[Part B: Moving a whole install to new hardware](#part-b-moving-a-whole-install-to-new-hardware)

---

## Part A: Moving an existing site onto vanityhost

### 1. Scope and current support

What vanityhost supports today (v0.1):

- **One static site per host** under `[site]`, served by Debian's Caddy 2.6 in the `www`
  container (`[roles.www]`), with optional apex-to-canonical redirect (`[site].canonical`,
  `[site].apex_redirect`), security headers (`[site.headers]`, `[site].strip_server_header`,
  `[site.svg].content_security_policy`), and optional BIND hidden-primary DNS (`[roles.ns]`).
- **Full v0.1 operational stack:** `01-base` through `14-integrity` — WireGuard-only admin
  and viewer access, internal `canary` + optional `honey` decoys, `defcon` (`0.8.1` with
  sender-bound rules and `vh-digest`), off-box age-sealed backups (`11-backup`, `vh-backup`,
  `phases/restore.sh`), automated container security updates (`12-updates`), disk & steady-state
  alerting (`13-disk`), host `auditd` + nightly AIDE (`14-integrity`), and the `roles/`
  manifest framework (`65-roles`).

Not built yet:

- Multiple sites per host (`[[sites]]`), single-IP mode, PostgreSQL (`db`) and FTPS (`ftp`)
  are planned for M2 ([ROADMAP.md#m2--v02-shared-ips-more-sites-database-upload](ROADMAP.md#m2--v02-shared-ips-more-sites-database-upload)).
- CMS containers (WordPress, Drupal, Joomla) are planned for M3
  ([ROADMAP.md#m3--v03-cms-containers](ROADMAP.md#m3--v03-cms-containers)).
- Automated site migration (`scan → manifest → dry run → execute → verify → cutover`) is
  planned ([ROADMAP.md#later--site-migration-tool](ROADMAP.md#later--site-migration-tool)).

---

## Moving a customer's site (P1 cutover)

The first customer pilot (P1, [ROADMAP.md#p1--first-customer-pilot-between-m1-and-m2](ROADMAP.md#p1--first-customer-pilot-between-m1-and-m2))
moves an existing site onto a dedicated vanityhost host without downtime and with a clean
rollback path.

**Site type (open decision, R7):** whether the pilot site is **static + Git** (served by `www`
today) or **private WordPress** (requiring a dedicated CMS container) is undecided with the
customer. The cutover sequence below applies to either; if WordPress is chosen, build and
validate its role manifest (`roles/<name>/manifest.toml`, [role-developer-guide.md](role-developer-guide.md))
before step 2.

### 1. Stage under a test hostname

1. Generate a fresh, neutral host config with `tools/new-config -i customer-input.toml -o config.toml --avoid <existing>.toml`
   so its private ranges, names, WireGuard port, and decoys never collide with your own host.
2. Temporarily point `[site].domain` (or a staging subdomain such as `staging.example.com`)
   at the new host's `[roles.www].public_ip` so you can obtain a real ACME certificate and
   test the full site over HTTPS without touching the live production domain.
3. Run `sudo ./install.sh -c config.toml` (`01-base` through `14-integrity`, confirming `02`,
   `03`, and `04` from a second SSH session) and enable `[backup].enabled = true` with two
   age recipients (YubiKey + offline paper key), an off-box `vh-backup` puller with
   `copy_to` and `require_copy = true`, and a proven test restore (`vh-backup restore --to /tmp/r`).
4. Deploy the site content (static tree under `[site].web_root`, or the staged CMS role) and
   let the customer review the staging hostname end to end: pages, forms/links, redirects,
   HTTPS headers, and mobile layout.

### 2. Pre-cutover checks

1. Run the passive self-test on the new host:

       sudo phases/10-selftest.sh -c config.toml apply --report-only

   Confirm `0 FAIL` across `10-firewall` … `88-integrity` (including `65-roles` and
   `80-backup`).
2. Verify off-box alerts (`defcon` live, not `--dry-run`) and workstation visibility
   (`clusterwatch --config ~/.config/clusterwatch/<customer>.toml --check 10`).
3. At least 24 hours before cutover, lower the DNS TTL on the live domain to `300` seconds.

### 3. DNS switch

1. Switch `[site].domain` in `config.toml` from the staging hostname to the real domain,
   re-run `sudo ./install.sh -c config.toml --only 07` (and `08`/`14` if watched paths
   changed), and verify `build/preview` Caddyfile and zone before applying.
2. Perform a final content/database sync from the old host (freeze writes briefly if dynamic).
3. Update DNS records (or secondary DNS primary IP if moving authoritative DNS onto `ns`) to
   point at the new host's `[roles.www].public_ip` (and `[roles.ns].public_ip`).
4. Verify live traffic immediately:
   - `curl -fsSI https://www.example.com/` (200/301, valid ACME cert, expected headers);
   - `dnscheck` (when `[roles.ns].enabled = true`);
   - `weblog -w`, `attackcheck`, and `clusterwatch --check 10`.

### 4. Two-week soak and rollback

- **Keep the old host running and untouched for 2 weeks** after cutover. Do not cancel the
  old server, delete its content, or revoke its TLS/DNS configuration during the soak window.
- **Rollback (if a defect appears):**
  1. Point the domain's DNS records (or secondary DNS primary IP) back to the old host's public
     IP; if moving back from `ns`, bump the old zone's SOA serial higher than the new host's.
  2. Verify traffic returns to the old host (`curl`, `dig`) and diagnose on the new host
     offline before scheduling a second cutover.
- **Decommission (after 2 clean weeks):** take one final archive of the old host, confirm
  nightly `vh-backup` snapshots and S3 object-locked copies of the new host are green, then
  retire the old host.

### 2. Scan the existing host

`TODO`: automated scanner that inspects an existing web/DNS host (document roots, virtual
hosts, redirects, TLS SANs, DNS records, and recent access-log URLs) and emits a manifest.

Manual inventory today:

- Web content tree to place under `[site].web_root` (default `/srv/www`).
- Domain and canonical hostname (`[site].domain`, `[site].canonical`, `[site].apex_redirect`).
- Custom response headers (`[site.headers]`) and SVG CSP (`[site.svg].content_security_policy`).
- Existing DNS zone records: MX/SPF/DMARC (`[dns.mail]`), CAA (`[dns.caa].issue`), and any
  other records (`[dns].extra`).
- Non-static features (redirects beyond apex-to-canonical, CGI/PHP/forms, databases):
  identify any gap not covered by the v0.1 static Caddyfile template.

### 3. Write the manifest and host config

`TODO`: machine-readable migration manifest schema (redirects, expected status codes,
verification URL list, asset inventory).

Supported today:

1. Copy `config.example.toml`, fill in the site, DNS, uplink, admin, WireGuard and alert
   facts, and generate the host config once:

       tools/new-config -i input.toml -o config.toml

   (Add `--avoid OTHER.toml` if you already run another vanityhost host.)
2. Validate the config and inspect the rendered files before touching the target host:

       python3 -I -B lib/config.py check config.toml
       python3 -I -B lib/render.py config.toml build/preview

   Check `build/preview/www/etc/caddy/Caddyfile` and `build/preview/ns/var/lib/bind/db.<domain>`
   against the existing site's behaviour.

### 4. Dry run

`TODO`: automated migration dry run reporting files to transfer, config diffs, and any
source-host directives that cannot be translated automatically.

Supported today:

- On the target Debian 13 host, run the read-only readiness check:

      sudo ./preflight.sh -c config.toml

  Fix every `FAIL` row before installing.

### 5. Execute: install host and copy site content

`TODO`: automated content sync, staging under a temporary hostname, and redirect
translation.

Supported today:

1. Prepare the required host files named in [install.md](install.md#run-installsh)
   (defcon binary + `[defcon].binary_sha256`, `[viewers].authorized_keys_file`, optional
   `[defcon].pull_authorized_keys_file`, and `[secrets].znc_config_file` if `znc` is on).
2. Install the host (stops after 02, 03 and 04 for confirmation from a new SSH session;
   04 over WireGuard):

       sudo ./install.sh -c config.toml

   `07-roles` creates `[site].web_root` (`root:root 0755`) inside `[roles.www].name` and
   never overwrites its contents.
3. Copy the static site files into `[site].web_root` inside `[roles.www].name` while the
   old host continues serving live traffic.

### 6. Verify before cutover

Supported today:

- Passive host self-test (writes nothing; verifies firewall, access, containers, logging,
  defcon, Caddy 2.6, HTTPS/headers, BIND serial):

      sudo phases/10-selftest.sh -c config.toml apply --report-only

- DNS health check (when `[roles.ns].enabled = true`):

      dnscheck

`TODO`:

- Automated URL verification replaying paths seen in the old host's access logs against the
  new host and comparing HTTP status codes, redirects, body content, security headers and
  SVG CSP.
- Pre-cutover TLS/ACME staging procedure (with `[site].tls = "acme"`, Caddy obtains a
  public certificate via ACME once DNS resolves to `[roles.www].public_ip`; `[site].tls =
  "internal"` uses Caddy's local CA for pre-cutover testing only).

### 7. Cutover and rollback

Supported today:

- Lower the existing DNS TTL ahead of cutover (vanityhost's `[dns].ttl` defaults to `300`).
- Switch DNS so `example.com` / `www.example.com` resolve to `[roles.www].public_ip` (or,
  if moving authoritative DNS onto `ns`, point the secondaries at `[roles.ns].public_ip`).
- Watch live traffic and health after cutover: `weblog -w`, `attackcheck`, `dnscheck`, and
  `clusterwatch --check 10`.
- **Rollback:** keep the old host running and unchanged during a soak window (e.g. two
  weeks per [ROADMAP.md#p1--first-customer-pilot-between-m1-and-m2](ROADMAP.md#p1--first-customer-pilot-between-m1-and-m2));
  revert DNS to the old host if a problem appears.

`TODO`: automated cutover checklist, post-cutover verification report, and decommission
steps for the old host.

---

## Part B: Moving a whole install to new hardware

### 1. Build strategy: parallel host, no in-place renumbering

Build the replacement Debian 13 host alongside the live host so the old host remains a
working rollback target until DNS cutover succeeds. (`phases/ct.sh` refuses to renumber
existing containers, so moving onto freshly installed containers via `install.sh` is the
supported path.)

Supported today:

- List the old host's backnet, honeynet and WireGuard CIDRs in `[admin].routed_networks` of
  the new input file, and generate the new config with `--avoid`:

      tools/new-config -i new-input.toml -o new-host.toml --avoid old-host.toml

  This draws disjoint `/24` private ranges (`[backnet].cidr`, `[honeynet].cidr`,
  `[wireguard].address`), distinct host/container names, a new `[wireguard].listen_port`,
  and distinct decoy profiles so your workstation can maintain WireGuard tunnels to **both**
  hosts simultaneously.

`TODO`: document or support a "same internal ranges/names" rebuild path when replacing a
host without running both concurrently (e.g. hardware failure restore).

### 2. New `/29` and uplink addressing

Supported today:

1. Set the new hardware's uplink settings in the input config:
   - `[uplink].interface` (the new host's NIC name)
   - `[uplink].block` (e.g. `203.0.113.216/29`)
   - `[uplink].gateway` (e.g. `203.0.113.217`)
   - `[uplink].host_ip` (e.g. `203.0.113.218`)
   - `[uplink].resolvers` and `[uplink].dns_search`
2. `tools/new-config` assigns the remaining usable addresses of `[uplink].block` to
   `[roles.www].public_ip`, `[roles.ns].public_ip`, `[roles.honey].public_ip` (if enabled),
   and `[wireguard].endpoint_ip`.
3. `preflight.sh` verifies that `[uplink].interface` exists and carries `[uplink].host_ip`
   with the default route via `[uplink].gateway`, and that the public addresses are free or
   local.
4. During `sudo ./install.sh -c new-host.toml`:
   - `02-uplink` adds the secondary public addresses live under the rollback timer and
     writes `/etc/network/interfaces` on `confirm`.
   - `03-firewall` renders `inet edge`, `ip edge_nat` (including SNAT of `ns` outbound
     NOTIFYs to the new `[roles.ns].public_ip`) and `bridge isolate` under the rollback
     timer.
   - `07-roles` creates the Incus network forwards on the new public addresses.

`TODO`: single-IP hardware migration (depends on M2b single-IP mode in
[ROADMAP.md#2b-single-ip-mode](ROADMAP.md#2b-single-ip-mode)).

### 3. Secrets, binaries and data to transfer

Supported today (prepare on the new host before or during install):

- If restoring from a `vh-backup` export (including disaster recovery or hardware replacement),
  `phases/restore.sh files --from DIR` restores host secrets and config before `install.sh`,
  and `phases/restore.sh apply --from DIR` restores site content, Caddy data, BIND zone (with
  a raised SOA serial), ZNC live state, and defcon state after `install.sh`
  ([sysop.md](sysop.md), [design/backup.md](design/backup.md)).
- Otherwise, prepare manually:
  - `[defcon].binary_file` matching `[defcon].binary_sha256` (build from a clean commit with
    `tools/build-defcon.sh`).
  - `[viewers].authorized_keys_file` (bare public keys for `clusterwatch`).
  - `[defcon].pull_authorized_keys_file` (bare public keys for `vh-digest`).
  - `[backup].recipients_file` and `[backup].pull_authorized_keys_file` (plus pinned
    `age-plugin-yubikey` if using a YubiKey recipient).
  - `[secrets].alerts_file` inside `logmon` (created with placeholders by `08-defcon` if
    absent; populate with Discord and ntfy credentials before enabling live alerting).
  - `[secrets].znc_config_file` on the host if `[roles.znc].enabled = true`.
  - `[secrets].honey_creds_file` (optional; `07-roles` generates random credentials for
    `[honey].cred_usernames` if absent).
  - `[wireguard].private_key_file` is generated fresh on the new host by `04-wireguard`
    (never copied from the old host unless intentionally keeping the same key).
  - Site files in `[site].web_root` inside `[roles.www].name`.

`TODO`:

- Automated transfer of live ZNC runtime state (`[roles.znc].datadir/configs/znc.conf` and
  `znc.pem`).
- Optional migration of Caddy's ACME certificate state to avoid rate limits or brief TLS
  gaps at cutover.
- Archiving and/or transferring historical `[logging].remote_dir` logs and
  `[defcon].out_dir` summaries off the old `logmon`.

### 4. WireGuard endpoints and workstation tooling

Supported today:

1. `tools/new-config` prints each peer's new `Address`, `Endpoint`
   (`<endpoint_ip>:<listen_port>`), and `AllowedIPs` (new WireGuard subnet and new
   `[backnet].cidr`).
2. Add a separate WireGuard interface on your workstation for the new host using the
   printed endpoint/ranges and the new host's public key (printed by `04-wireguard` on
   `apply`). Leave the old host's workstation tunnel untouched.
3. Run `sudo ./install.sh -c new-host.toml` on the new host, confirming `02-uplink`,
   `03-firewall`, and `04-wireguard` (over the new WireGuard tunnel).
4. Test workstation tools against the new host without overwriting your live configs:

       clusterwatch --config /path/to/new-clusterwatch.toml --check 10
       tools/install-digest.sh --name newhost
       vh-digest --config ~/.config/vh-digest/newhost.toml --dry-run

`TODO`:

- Multi-cluster switching in `clusterwatch` (`clusterwatch --cluster <name>`, planned in
  [ROADMAP.md#p1--first-customer-pilot-between-m1-and-m2](ROADMAP.md#p1--first-customer-pilot-between-m1-and-m2)).
- Updating or staging the workstation dead-man switch (`logmon-deadman`, outside this
  repository) alongside the new host.
- Checklist for updating secondary/mobile WireGuard peers (e.g. phone) and retiring the old
  tunnel interface.

### 5. DNS, secondaries and glue records

Supported today:

- `07-roles` renders `/var/lib/bind/db.<domain>` with the new public `A` records (apex and
  `[site].canonical` → `[roles.www].public_ip`, `[dns].primary_ns_name` →
  `[roles.ns].public_ip`, `[dns].host_name` → `[uplink].host_ip` if set,
  `[roles.honey].dns_name` → `[roles.honey].public_ip` if enabled).
- `03-firewall` admits `53/tcp+udp` to `ns` only from `[dns].transfer_from` +
  `[dns].notify_to` and SNATs outbound NOTIFYs to `[roles.ns].public_ip`.
- **Secondaries:** update the secondary DNS provider's master/primary IP (for Hurricane
  Electric: the zone's primary address) from the old `[roles.ns].public_ip` to the new
  `[roles.ns].public_ip` (printed by `tools/new-config`), then check transfer and serial
  sync from the new host:

      dnscheck

- **Glue records:** when `[dns].ns_records` uses external secondaries (default
  `ns1.he.net.`–`ns5.he.net.`), no in-bailiwick registrar glue records need to change. If
  the domain publishes an in-bailiwick nameserver (e.g. `ns1.example.com.`), update its
  registrar glue record to the new `[roles.ns].public_ip` before retiring the old `/29`.

`TODO`:

- **SOA serial continuity across hosts:** `07-roles` invokes `lib/render.py` without
  `--serial`, so a fresh host starts at `YYYYMMDD01`. If the old host already served a
  higher serial on the same day (e.g. `YYYYMMDD03`), secondaries will ignore the new
  primary until the new zone's serial is higher (`lib/render.py --serial YYYYMMDDNN`
  supports an explicit serial, but `07-roles` does not yet take one).
- Automated verification that every server in `[dns].ns_records` has pulled the new serial
  and serves the new `/29` records.
- Reverse DNS (`PTR`) updates at the hosting provider for the new `/29`, if used.

### 6. Cutover and rollback

Supported today:

1. **Pre-cutover verification on the new host:**
   - Run the passive self-test:

         sudo phases/10-selftest.sh -c new-host.toml apply --report-only

   - Optionally run the active red-team round while `[defcon].dry_run = true` (refused
     otherwise unless `VH_SELFTEST_PAGES_OK=1`):

         sudo phases/10-selftest.sh -c new-host.toml redteam

   - Fill in `[secrets].alerts_file` on `logmon`, set `[defcon].dry_run = false`, re-run
     `sudo ./install.sh -c new-host.toml --only 08`, and verify `sudo phases/08-defcon.sh -c
     new-host.toml status`.
2. **Cutover:**
   - Lower `[dns].ttl` in advance on the old host (default `300`).
   - Do a final sync of `[site].web_root` (and ZNC config if used) to the new host.
   - Switch the DNS secondaries' primary IP to the new `[roles.ns].public_ip` (and update
     any registrar glue records).
   - Verify on the new host: `dnscheck`, HTTPS/ACME certificate issuance on `www`, `weblog
     -w`, `attackcheck`, and `clusterwatch --config ... --check 10`.
   - Switch your workstation's `~/.config/clusterwatch/config.toml` and `vh-digest` timer to
     the new host.
3. **Rollback:**
   - Keep the old host, its `/29`, and its WireGuard tunnel running untouched during the
     soak window.
   - To roll back, point the DNS secondaries (and any glue) back to the old
     `[roles.ns].public_ip` (bumping the old zone's SOA serial above what the new host
     served) and point workstation tools back to the old host.

`TODO`:

- Automated cutover script and soak-period checklist.
- Post-cutover decommission checklist for the old hardware (final off-box archive of
  `[logging].remote_dir` and `[defcon].out_dir`, disabling old alert tokens/webhooks,
  removing old WireGuard interface on workstation, wiping/cancelling the old server).
