# Customer guide

A plain-language guide for website owners hosted on a vanityhost server. You do not need
to be a system administrator to use this guide. Where a feature is still planned and not
yet available, it is marked **Planned** with a link to [ROADMAP.md](ROADMAP.md).

All domain names, IP addresses and contact details below (`example.com`,
`198.51.100.216/29`, `operator@example.com`) are placeholders; your operator will give you
your real details separately.

---

## 1. What you get

- **Your own dedicated server:** your site runs on its own Linux (Debian 13) server, not
  on shared hosting alongside other businesses. Each service on the server (your web
  server, your DNS server if hosted here, and the logging/monitoring system) runs inside
  its own isolated container so a problem in one cannot freely reach the others.
- **Your website over HTTPS:** visitors reach your site at `https://www.example.com` (and
  `https://example.com` redirects automatically when configured). The web server obtains
  and renews public HTTPS certificates automatically and sends standard browser security
  headers (including HSTS and script-blocking protection for SVG files) on both normal
  pages and error pages.
- **Built-in monitoring and tripwires:** the server collects web access logs, firewall
  blocks, login activity, DNS health checks (when DNS is hosted here), and periodic
  "still alive" heartbeats inside a dedicated monitoring container. It also runs an
  internal decoy ("canary") that no normal traffic ever touches, so any unauthorized
  exploration inside the server triggers an immediate alert.
- **Who watches it:** your operator receives automated alerts and daily activity
  summaries, and can inspect live read-only log views from their workstation.
- **Daily local snapshots (NOT backups):** the server takes daily container snapshots
  locally for short-term rollback (kept for 7 days by default). **Local snapshots are not
  backups** — they live on the same server and disk, so a disk failure or a compromise
  can take them too. Your site is **not** backed up off the server automatically today;
  off-box backups are **Planned**
  ([ROADMAP.md#p1--first-customer-pilot-between-m1-and-m2](ROADMAP.md#p1--first-customer-pilot-between-m1-and-m2)).
  Always keep your own copy of your website files.
- **Customer status console:** a read-only desktop log viewer (`clusterwatch`,
  including a standalone Windows build — see [§7. Windows](#7-windows)) connects over
  WireGuard as the restricted `viewer` account. Dedicated per-peer customer WireGuard
  scoping is **Planned**
  ([ROADMAP.md#p2--customer-console-after-p1](ROADMAP.md#p2--customer-console-after-p1)).

---

## 2. Connecting with WireGuard

**What WireGuard is:** WireGuard is a lightweight, encrypted private tunnel (VPN) between
your laptop or phone and your server. Your public website (`https://www.example.com`) is
open to everyone on the internet and **does not** require WireGuard. WireGuard is only
for private access that is intentionally hidden from the public internet so attackers
cannot reach login screens or administrative ports.

**What exists today vs. what is planned:**

- Today, the server's firewall and WireGuard setup treat all configured WireGuard peers
  under the same server-wide forwarding rules; dedicated per-peer customer WireGuard
  access (limiting a customer device to read-only status/console access only) and the
  Windows customer console are **Planned**
  ([ROADMAP.md#p2--customer-console-after-p1](ROADMAP.md#p2--customer-console-after-p1)).
- Until that customer console is built, you do not need a WireGuard profile unless your
  operator specifically sets one up for you.

**If your operator gives you a WireGuard configuration:**

1. **Install the official WireGuard app** for your device (Windows, macOS, Linux, iOS, or
   Android) from the official WireGuard website or your device's official app store.
2. **Import the configuration** your operator provides:
   - On a laptop: save the `.conf` file they give you, open the WireGuard app, choose
     **Import tunnel(s) from file**, and select that file.
   - On a phone: open the WireGuard app, tap **+**, and either scan the QR code or import
     the `.conf` file.
3. **Turn the tunnel on only when you need it:** switch the tunnel **Active** before
   connecting to private services on your server, and switch it **Inactive** when done (or
   leave it on if your operator advises you to — the configuration routes only your
   server's private addresses through the tunnel, not your general internet browsing).
4. **Delete the temporary transfer copy** of the `.conf` file (for example, from your
   Downloads folder or messaging app) once it is imported into the WireGuard app.

---

## 3. Publishing your site

**How publishing works today:**

- Your server hosts **one static website** (HTML, CSS, JavaScript, images, PDFs and other
  static files). There is no database, PHP runtime, web upload form or FTP/FTPS server on
  the host today.
- To publish a new page or update existing content, send your updated files (or edits) to
  your operator. Your operator copies them into the web container on your server and
  checks that the live site loads cleanly over HTTPS.
- If you need changes to your domain name, redirects, email DNS records (MX/SPF/DMARC),
  or other DNS entries, ask your operator — those are updated through the server's
  configuration and verified automatically before going live.

**Planned publishing methods (not yet built):**

- **Git-based static site edits** (plus a small isolated form-to-email handler for
  contact or order forms): **Planned** for the pilot
  ([ROADMAP.md#p1--first-customer-pilot-between-m1-and-m2](ROADMAP.md#p1--first-customer-pilot-between-m1-and-m2)).
- **Encrypted file upload (FTPS)** and **multiple sites per server**: **Planned** for M2
  ([ROADMAP.md#m2--v02-shared-ips-more-sites-database-upload](ROADMAP.md#m2--v02-shared-ips-more-sites-database-upload)).
- **Private WordPress (and other CMSs):** your public site stays open to visitors while
  the WordPress admin login (`/wp-admin`, `/wp-login.php`) is reachable only over
  WireGuard and returns "not found" to the public internet — **Planned** for M3
  ([ROADMAP.md#m3--v03-cms-containers](ROADMAP.md#m3--v03-cms-containers)).

---

## 4. Alerts: what they mean and when you will hear from us

Automated monitoring runs continuously on your server, and alerts go to your operator
(there are no automated alerts sent directly to you today).

- **Everyday internet noise (no action needed from you):** every server on the internet is
  scanned around the clock by automated bots probing for common vulnerabilities or trying
  random ports. The firewall drops unwanted traffic and logs it automatically. Your
  operator sees these totals in a daily summary; routine scanning does not mean your site
  has been broken into, and we will not wake you up for background noise.
- **Operational issues (operator investigates; we contact you if your site is affected):**
  if a part of the server stops checking in, your operator is paged; if your website starts
  returning server errors or DNS stops syncing cleanly with the secondary DNS servers, the
  operator is alerted in a batched summary; disk use is in the daily summary. Either way
  the operator investigates. You will hear from the operator if visitors are affected, if
  scheduled maintenance is needed, or if a change is required at your domain registrar.
- **Suspected or confirmed security incident (immediate action; you will be notified):**
  if monitoring detects an unexpected login, blocked traffic trying to jump between
  containers, or anything touching the internal tripwire, your operator investigates
  immediately. If a compromise is ever confirmed, our policy is **never** to "clean up"
  and hope for the best: the operator preserves forensic logs, isolates the server,
  rebuilds a clean server from scratch with brand-new keys and credentials, puts your
  website files back from an off-server copy (automated off-box backups are **Planned**:
  [ROADMAP.md#p1--first-customer-pilot-between-m1-and-m2](ROADMAP.md#p1--first-customer-pilot-between-m1-and-m2)),
  and contacts you — including issuing fresh WireGuard credentials if you had any.

---

## 5. Who to contact and what to include

Replace the placeholder details below with the contact information your operator gives
you:

- **Operator:** `[Operator Name]`
- **Email (routine requests and site updates):** `operator@example.com`
- **Urgent phone / text (site down, suspected compromise, lost device):** `+1-555-0100`
- **Hours / response expectation:** `[e.g. business hours for updates; urgent alerts monitored 24/7]`

**What to include when you reach out:**

- **Site updates or DNS changes:** your domain (`example.com`), the files or exact changes
  wanted, and whether there is a target launch time.
- **Website or connection problems:**
  - The exact URL you visited (for example, `https://www.example.com/contact`).
  - What you expected to happen and what happened instead (exact error text or a
    screenshot).
  - The date, time, and your time zone when it happened.
  - Which device and network you were on (home Wi-Fi, mobile data, or WireGuard on/off).
- **Lost or stolen device (or accidentally shared WireGuard config):** call or message
  immediately with the device name (for example, "work laptop" or "phone") and roughly
  when it went missing so your operator can revoke that device's access right away.

---

## 6. What you must never do

- **Never share your WireGuard config file or QR code** — not with coworkers, friends,
  contractors, or another one of your own devices. Every person and every device must have
  its own key and config so access can be revoked individually if a device is lost.
- **Never upload or email private keys, WireGuard configs, or passwords in plain text**,
  and never put sensitive files inside the folder of files you send for your website
  (anything in the web root is publicly readable on the internet).
- **Never change your domain's nameservers, DNS records, or registrar settings** without
  checking with your operator first. Uncoordinated DNS changes can break your website,
  stop HTTPS certificates from renewing, or disrupt email delivery.
- **Never run security scanners or probe your server's IP addresses or ports** yourself
  (or hire a third party to scan it) without telling your operator in advance. Probes look
  identical to an attack; from inside WireGuard they touch the internal tripwire, which
  pages the operator as a suspected compromise.
- **Never delay reporting a lost, stolen, or compromised device** that holds a WireGuard
  config or key for your server. Revoking a single device takes minutes once your operator
  knows.

---

## 7. Windows

If your operator gives you the Windows **YaLt** (`yalt-windows-x86_64.exe`, formerly
`clusterwatch.exe`, <https://github.com/tymrek/YaLt>) viewer to inspect your server's
read-only logs from a Windows 10 or Windows 11 PC, follow these steps.

### Prerequisites

1. **Windows 10 (1809 or newer) or Windows 11 (64-bit).** `yalt-windows-x86_64.exe` is a single
   self-contained executable — you do not need to install any Visual C++ runtime.
2. **Windows OpenSSH Client** (`C:\Windows\System32\OpenSSH\ssh.exe`): included by default
   on modern Windows 10/11. If YaLt reports that `ssh.exe` is missing, open
   **Settings → System → Optional features**, click **Add a feature**, and install
   **OpenSSH Client**.
3. **WireGuard for Windows:** install the official WireGuard app from
   <https://www.wireguard.com/install/> and import the `.conf` file your operator gave you
   (see [§2. Connecting with WireGuard](#2-connecting-with-wireguard)). Remember the
   tunnel name shown in the WireGuard app (for example `example`).

### Installation and configuration

1. **Download and verify the program:** download `yalt-windows-x86_64.exe` (pinned **v0.2.0**)
   from <https://github.com/tymrek/YaLt/releases/tag/v0.2.0>, save it in a convenient folder
   such as `C:\Users\<you>\AppData\Local\Programs\yalt\yalt.exe`, and verify its SHA-256 in
   PowerShell before running:

   ```powershell
   (Get-FileHash .\yalt.exe -Algorithm SHA256).Hash.ToLower()
   # Expected v0.2.0 SHA-256:
   # 83786db6e7d8d19dad889e91909a7aa5b40d39059e16e387756f448f4013c380
   ```

2. **Save your SSH key and server fingerprint:**
   - Place the private key file your operator authorised for the restricted `viewer`
     account in `%USERPROFILE%\.ssh\viewer_ed25519`.
   - Add the server's SSH public host key line (provided by your operator) to
     `%USERPROFILE%\.ssh\known_hosts`. YaLt always verifies the server's host
     key and will refuse to connect if the key is missing or has changed.
3. **Create the configuration file** at `%APPDATA%\yalt\yalt.toml` (press
   `Win+R`, type `%APPDATA%`, create a `yalt` folder, and save `yalt.toml`
   inside it). Start from the vanityhost profile
   ([docs/profiles/vanityhost.toml](https://github.com/tymrek/YaLt/blob/main/docs/profiles/vanityhost.toml))
   — if migrating an older `clusterwatch` `config.toml`, **append the `[[tabs]]` from the
   profile and change only the top-level `title`** (otherwise you get generic tabs, and a
   blanket replace on `^title` renames every tab):

   ```toml
   title = "YaLt · example.com"

   # Restricted read-only viewer account over WireGuard
   ssh_host = "viewer@10.20.0.1"
   ssh_args = ["-i", "%USERPROFILE%\\.ssh\\viewer_ed25519"]

   # Exact tunnel name from WireGuard for Windows (set "" to skip the check)
   wg_interface = "example"

   # Leave empty on customer Windows installs
   heartbeat_remote = ""

   # Append [[tabs]] from docs/profiles/vanityhost.toml below this line.
   ```

4. **Turn on WireGuard first:** open **WireGuard for Windows** and click **Activate** on
   your tunnel. YaLt checks whether the tunnel is active, but never tries to
   start or change WireGuard on its own.
5. **Verify the connection (optional):** open PowerShell in the folder containing
   `yalt.exe` and run:

   ```powershell
   .\yalt.exe --check 10
   ```

   Each enabled log tab should print `OK` or `QUIET`. If any tab reports `FAIL`, copy the
   output and send it to your operator.
6. **Launch `yalt.exe`:** double-click `yalt.exe` (or run it from
   PowerShell). The status bar will show `WireGuard: up` and `heartbeat: off` (heartbeat
   pulls require `rsync` and operator-only access to the monitoring container, so they are
   disabled on customer Windows installs). Use **Ctrl+C** or the **Copy** buttons to copy
   log lines, and right-click a URL to open it in your default Windows browser.
