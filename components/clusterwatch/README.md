# clusterwatch

Desktop log viewer for a vanityhost cluster (Rust, `eframe`/`egui`).

One tab per log source, fed over SSH by the host's read-only viewer scripts
(`weblog -w`, `scopelog`, `honeylog`, `defconlog`, `attackcheck 10`, `dnscheck`).
When a streaming tab drops and reconnects, overlapping backlog lines (`-n 20`)
already shown are skipped without losing lines from the gap, and a single dim
`--- reconnected ---` marker line is inserted. Designed to connect as the
restricted `viewer` user (`phases/09-viewers.sh`, forced command
`/usr/local/bin/vh-view`) so neither operator nor customer sessions need an
administrative shell on the server.

## Usage

```text
clusterwatch [--config FILE] [--tab N] [--check [SECONDS]]
clusterwatch --help | --version
```

- `--config FILE` — TOML config file. Default:
  - Linux: `$XDG_CONFIG_HOME/clusterwatch/config.toml` (or `~/.config/clusterwatch/config.toml`)
  - Windows: `%APPDATA%\clusterwatch\config.toml`
- `--tab N` — initial tab index (`0..5`, or `6` for Digest when `digest_file` is set).
- `--check [SECONDS]` — headless connection test (default 20 s, no window); runs
  every tab once and prints `SUMMARY` lines (`OK` / `QUIET` / `FAIL`). Exit `0`
  when no tab failed, `1` on failure, `2` if WireGuard is down or config is
  missing.

Copy `clusterwatch.example.toml` to your config path and fill in your server's
values. Keep real values in a git-ignored file (such as `clusterwatch.toml`).

## Linux

Needs Rust 1.88 or newer (`rust-version` in `Cargo.toml`, required by the locked
`image`, `icu_*`, and `sha2` dependencies): use `rustup` stable. Debian 13's packaged
rustc is older and can't build it.

```sh
cargo test
cargo build --release
./target/release/clusterwatch --check 10
```

On Linux, `clusterwatch` checks `wg_interface` with `ip link show`, starts
`wg_unit` with `systemctl start` if down, pulls `logmon`'s heartbeat with
`rsync` (when `heartbeat_remote` is set), optionally shows a non-scrolling
**Digest** tab when `digest_file` is set (polled every 60 s; turns red when a
new digest has DEFCON 3 or worse, cleared once viewed and remembered across
restarts as a SHA-256 hash in `$XDG_STATE_HOME/clusterwatch/digest-seen` or
`~/.local/state/clusterwatch/digest-seen`, and `%LOCALAPPDATA%\clusterwatch\digest-seen`
on Windows; hidden when unset), and mirrors text selections to the X11 PRIMARY
selection via `arboard`. See `docs/sysop.md#clusterwatch` and
`tools/install-clusterwatch.sh`.

## Windows

`clusterwatch.exe` is a standalone 64-bit Windows 10/11 executable (static MSVC
CRT — no Visual C++ Redistributable required).

### Prerequisites

1. **Windows 10 or Windows 11 (64-bit).**
2. **Windows OpenSSH Client** (`C:\Windows\System32\OpenSSH\ssh.exe`): installed
   by default on Windows 10 1809+ and Windows 11. If missing, install **OpenSSH
   Client** in *Settings → System → Optional features*.
3. **WireGuard for Windows**: install from <https://www.wireguard.com/install/>
   and import the `.conf` tunnel file provided by your operator.

### Install and configure

1. Place `clusterwatch.exe` in a folder of your choice (for example
   `%LOCALAPPDATA%\Programs\clusterwatch\clusterwatch.exe`).
2. Save the SSH private key your operator authorised for the restricted `viewer`
   user at `%USERPROFILE%\.ssh\viewer_ed25519`, and add the server's SSH host key
   to `%USERPROFILE%\.ssh\known_hosts` (`StrictHostKeyChecking=yes` is always
   enforced).
3. Create `%APPDATA%\clusterwatch\config.toml`:

   ```toml
   title = "clusterwatch · example.com"

   # Restricted viewer account over WireGuard (never the admin user)
   ssh_host = "viewer@10.20.0.1"
   ssh_args = ["-i", "%USERPROFILE%\\.ssh\\viewer_ed25519"]

   # Exact tunnel name as shown in the WireGuard for Windows app ("" skips check)
   wg_interface = "vanityhost"

   # Leave empty on Windows / customer installs (see Platform notes below)
   heartbeat_remote = ""
   ```

   (`~/`, `~\`, `%USERPROFILE%`, and `%APPDATA%` are expanded inside `ssh_args`
   and `heartbeat_key`; paths with spaces are passed directly without shell
   quoting.)
4. Activate your tunnel in **WireGuard for Windows**.
5. Test from PowerShell or Command Prompt:

   ```powershell
   .\clusterwatch.exe --help
   .\clusterwatch.exe --check 10
   ```

   Once all tabs report `OK` or `QUIET`, run `clusterwatch.exe` normally.

### Windows platform differences

- **SSH (`ssh.exe`):** Looks up `%SystemRoot%\System32\OpenSSH\ssh.exe` first,
  then `Sysnative`, then `%PATH%`, and invokes it directly with OS argv (no
  `sh -c` or `cmd /c`, and with `CREATE_NO_WINDOW` so background SSH processes
  do not flash console windows). Prints an actionable error if `ssh.exe` is
  missing.
- **WireGuard:** Checks the official WireGuard for Windows service
  (`sc.exe query WireGuardTunnel$<wg_interface>`) and never attempts to start or
  elevate a tunnel. Set `wg_interface = ""` to skip the check (`WireGuard: not
  checked`).
- **Clipboard:** Uses standard Windows Ctrl+C / Copy buttons through `egui`. X11
  PRIMARY selection is disabled on Windows.
- **Renderer:** Uses `eframe`'s `wgpu` renderer on Direct3D 12 (falling back to
  Microsoft's built-in WARP software rasteriser on VMs, Remote Desktop, and
  basic display drivers where Windows' GDI OpenGL is only 1.1). Linux keeps
  `glow`.
- **URL open:** Right-click *Open …* delegates through `eframe`/`webbrowser` to
  the Windows default browser (`AssocQueryStringW`), never `xdg-open`.
- **Heartbeat pull:** Disabled on Windows. On vanityhost, `logmon`'s `spool`
  pull user uses a forced `rrsync -ro` command (`phases/08-defcon.sh`), which
  speaks only the `rsync` protocol, and native Windows does not include `rsync`
  (nor do customer `viewer` accounts have `logmon` pull keys). With
  `heartbeat_remote = ""` (the Windows default), the status bar shows
  `heartbeat: off`; if `heartbeat_remote` is set on Windows, the status bar
  shows `heartbeat unavailable on Windows (requires rsync)`.

## Cross-compiling for Windows from Linux

This project targets **`x86_64-pc-windows-msvc`** via **`cargo-xwin`** rather
than `x86_64-pc-windows-gnu` (`mingw-w64`):

- **No `sudo` or system packages needed:** `rustup` already bundles `rust-lld`,
  `cargo-xwin` downloads the official Microsoft CRT and Windows SDK into user
  cache (`~/.cache/cargo-xwin/`), and `clusterwatch` has zero C (`cc`) crates on
  Windows. By contrast, `x86_64-pc-windows-gnu` requires installing system
  `gcc-mingw-w64-x86-64` import libraries (`libkernel32.a`, `libmingw32.a`,
  `libgcc_eh.a`).
- **Native Windows binary:** `.cargo/config.toml` sets
  `-C target-feature=+crt-static`, producing a single PE32+ executable that
  imports only standard Windows 10/11 system DLLs (zero `VCRUNTIME140.dll` or
  mingw runtime DLLs).

Exact user-space build steps on Linux:

```sh
# 1. One-time toolchain setup (no sudo)
rustup target add x86_64-pc-windows-msvc
cargo install cargo-xwin --locked

# 2. Build and clippy (using rustup's bundled rust-lld)
SYSROOT=$(rustc --print sysroot)
export PATH="$SYSROOT/lib/rustlib/x86_64-unknown-linux-gnu/bin:$PATH"
export CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_LINKER=rust-lld

cd components/clusterwatch
cargo xwin clippy --target x86_64-pc-windows-msvc --all-targets -- -D warnings
cargo xwin build --release --target x86_64-pc-windows-msvc
```

Output binary: `target/x86_64-pc-windows-msvc/release/clusterwatch.exe`.
