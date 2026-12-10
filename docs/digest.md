# The digest (vh-digest)

Once a day, a short report on the previous UTC day: how many events at each DEFCON level
(and the change against the day before), the rules that fired, the busiest hostile sources,
anything at DEFCON 3 or worse, hosts that went quiet, disk use and the heartbeat. It runs on
**your workstation**, not on the host: it pulls defcon's hourly summaries from logmon over
WireGuard, and the host never sends anything out for it.

Source: `components/digest/vh-digest` (one Python file, standard library only, Python ≥ 3.11).
Its config: `components/digest/config.example.toml`.

## The disk section

From `disk.json`, which the host's disk check (13-disk) pushes into logmon's out_dir every
run, so the pull brings it along. Per filesystem: % used, live growth in MB/day, inodes, on
the storage pool the snapshots now and at steady state, and the fill date (`>1y` when far off
or not growing); then the roles by live size, and any active disk alert in bold. No
disk.json, or one older than 2 hours: `**disk: STALE …**`. The model sees only the numbers
(highest % used and inodes, the nearest fill date, the alert count), no paths or names.

## The updates section

From `updates.json`, which the host's update run (12-updates) pushes into logmon's out_dir:
the host (reboot required, and for how long, in bold), then one line per container:
pending security updates and their age, the last applied run, FAILED or behind in bold, the
canary's manual refresh and honey's rebuild-only noted. No updates.json, or one older than
36 hours: `**updates: STALE …**`. The model sees four integers only (containers behind,
pending in total, failed, the host's reboot days): no package, container or error text.

## Who writes the text: `[llm].provider`

| provider | What happens | What leaves your workstation |
|---|---|---|
| `none` (default) | A fixed template turns the numbers into 3–5 sentences. | Nothing (unless you set a Discord webhook). |
| `ollama` | A local model writes the prose. | Nothing, if `endpoint` is on your machine or LAN. |
| `openai-compatible` | Any `/v1/chat/completions` endpoint (vLLM, llama.cpp server, LM Studio, a hosted API). | The aggregated numbers, to `endpoint`. |
| `anthropic` | Claude, through the Messages API (`model` default `claude-opus-5-5`, low effort). | The aggregated numbers, to Anthropic. |

A model is an explicit opt-in, and it only writes the prose: the numbers block under it is
always computed by vh-digest, and the footer says who wrote the prose (`prose: template` or
`prose: <provider> <model>`). What a model receives: counts per level, rule names with their
counts and number of distinct sources, the top hostile IP addresses with their counts, and
the DEFCON 3+ list with keys that aren't IP addresses replaced by `(not shown)`. It never
receives a log line, a URI, a user name, a host name or anything else an attacker can write
into a log: those can't steer the model. If the model fails (unreachable, HTTP error,
refusal, empty answer), the digest still goes out with the template prose and a note.

`[llm].style` sets a prose voice (never rhyme/metre, which small local models do poorly).
Built-in styles: `"shipping forecast"`, `"captain's log"`, `"noir detective"`,
`"nature documentary"`, and `"haiku"` (one-line haiku headline followed by plain prose).
Setting `style = "random"` picks a style each day from `[llm].styles` (default: all five
built-in styles), deterministic per date and never repeating two days running; the chosen
style is printed in the footer. Every prompt instructs the model to preserve every number
verbatim and forbids style-invented numbers (such as Beaufort forces, stardates, or extra
measurements), and the styled text always appears above the unchanged computed facts/alerts
block. If the model drops or alters any fact number (or invents one), vh-digest falls back
to the plain template prose for that day and notes the fallback in the footer. `style` has
no effect with `provider = "none"`.

Each run also writes `latest_file` (default `~/.local/state/vh-digest/latest.txt`, `""` =
off) atomically (temp file + `fsync` + `os.replace`, mode `0600`) with a machine-readable
first line (`VH-DIGEST date=YYYY-MM-DD defcon=N style=...`), the styled prose, the plain
`--- facts ---` block, footer, and closing `VH-DIGEST-END` sentinel.

API keys live in a file of their own (`api_key_file`, mode 0600), never in the config.
For Anthropic: create a key in the Claude Console (console.anthropic.com → API keys) and
put it in that file.

## Set it up

1. **Pull access on the host.** Make a key pair on your workstation, e.g.
   `ssh-keygen -t ed25519 -N '' -C vh-digest -f ~/.ssh/vh-pull_ed25519`, put the public
   half on the host in the file `[defcon].pull_authorized_keys_file` names (bare public keys,
   one per line; 08 adds the options), and run `sudo ./install.sh -c config.toml` (or
   `--only 08`). 08 creates `[defcon].pull_user` (default `spool`) in logmon, whose key can
   only `rsync` `[defcon].out_dir`, read-only, over WireGuard
   ([install.md#08-defcon](install.md#08-defcon)). `[wireguard.forward].logmon_ssh` must be
   true (the default).
2. **Install vh-digest** on your workstation, as yourself (no sudo), from a checkout:
   `tools/install-digest.sh --name mycluster` (one name per cluster; `--at HH:MM` UTC,
   default 06:30). It installs `~/.local/bin/vh-digest`, creates
   `~/.config/vh-digest/mycluster.toml` (0600) from the example only if it doesn't exist, and
   a systemd user timer (`Persistent=true`: a run missed while the machine was off happens at
   the next boot).
3. **Edit the config:** `remote = "spool@<[roles.logmon].backnet_ip>:./"`,
   `ssh_key = "~/.ssh/vh-pull_ed25519"`, and optionally `webhook_file` (a 0600 file holding a
   Discord webhook URL; without one the digest is only written to `digest_dir`).
4. **Accept logmon's host key once**, over the tunnel:
   `ssh -i ~/.ssh/vh-pull_ed25519 spool@<logmon backnet_ip>` (it answers that it only runs
   rsync; that's fine), or keep the key in a separate file named by `known_hosts`.
5. **Try it:** `~/.local/bin/vh-digest --config ~/.config/vh-digest/mycluster.toml --dry-run`
   prints yesterday's digest without posting. Then enable the timer:
   `systemctl --user daemon-reload && systemctl --user enable --now vh-digest-mycluster.timer`
   (or rerun install-digest.sh with `--enable`).

Updating: rerun `tools/install-digest.sh --name mycluster`: the program is replaced, your
config is left as it is.

## Options

`vh-digest [--config FILE] [--date YYYY-MM-DD] [--dry-run] [--no-pull] [--no-llm]`:
`--date` the UTC day (default yesterday), `--dry-run` print instead of posting, `--no-pull`
use what's in `local_dir`, `--no-llm` the template even when a provider is set. Every digest
is also written to `digest_dir/digest-<day>.md`. Exit: 0 written (and posted), 1 no data or
the post failed, 2 config error.

## Config keys (`~/.config/vh-digest/<name>.toml`)

| Key | Default | Meaning |
|---|---|---|
| `title` | `"cluster digest"` | First line of the digest. |
| `remote` | `"spool@10.10.10.224:./"` | rsync source: the pull user at logmon's backnet address. The path is always `./` (rrsync's root is `out_dir`). |
| `ssh_key` | `"~/.ssh/logmon_ed25519"` | Private key whose public half is in `[defcon].pull_authorized_keys_file`. |
| `known_hosts` | `""` | `""`: ssh's own known_hosts. Else a file with logmon's host key (checked strictly). |
| `local_dir` | `"~/vh-digest/spool"` | Where the pulled summaries go (0700). |
| `digest_dir` | `"~/vh-digest/digests"` | Every digest, as `digest-<day>.md`. |
| `latest_file` | `"~/.local/state/vh-digest/latest.txt"` | Fixed file updated atomically (temp + rename, 0600) on each run with `VH-DIGEST date=… defcon=… style=…` header and `VH-DIGEST-END` sentinel; `""` = off. |
| `webhook_file` | `""` | A file holding a Discord webhook URL; `""` = no post. |
| `host_label` | `"host"` | How the host is named in the disk line. |
| `backup_state_file` | `""` | vh-backup's state file, when the puller runs on this machine (`~/.local/state/vh-backup/<name>.json`): adds `backup: last good <time> (snapshot, size, check)`, or `**backup: NONE for N days**` with the last error once older than `backup_stale_hours`. |
| `backup_stale_hours` | `36` | See above. |
| `[llm].provider` | `"none"` | `none`, `ollama`, `openai-compatible`, `anthropic`. |
| `[llm].endpoint` | per provider | ollama `http://127.0.0.1:11434`; anthropic `https://api.anthropic.com`; openai-compatible: required (`https://host/v1`). |
| `[llm].model` | per provider | Required for ollama and openai-compatible; anthropic `claude-opus-5-5`. |
| `[llm].api_key_file` | `""` | 0600 file with the API key. Required for anthropic, optional for openai-compatible. |
| `[llm].style` | `""` | Voice style (`""` plain, `"random"`, built-in: `"shipping forecast"`, `"captain's log"`, `"noir detective"`, `"nature documentary"`, `"haiku"`, or custom voice). Model output failing the number-preservation check falls back to plain text. |
| `[llm].styles` | `[]` | Pool of styles for `style = "random"` (`[]` = all five built-in styles; deterministic per date, never repeats two days running). |
| `[llm].timeout_s` | `300` | Per request. |
| `[llm].wait_hours`, `[llm].check_minutes` | `0`, `10` | ollama only: keep retrying this long, every N minutes, while the server is down (a game holding the GPU). |

An unknown key is a config error (exit 2), so a typo can't silently fall back to a default.

## Testing

`python3 -I components/digest/test_digest.py` runs offline: a fake spool with
attacker-controlled keys planted and a local HTTP server standing in for each provider; it
checks that the default makes no request, that each backend gets the right request with
only counts, rule names and IPs, that a failing backend still yields a digest, and the config
errors. `lab/test-digest.sh` tests the pull access and a real pull over the lab tunnel.

Troubleshooting: [troubleshooting.md#the-digest](troubleshooting.md#the-digest).
