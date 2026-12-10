# Security Policy

## Reporting a vulnerability

**Do not open a public issue or pull request for a security vulnerability.**

Report vulnerabilities privately to:

- Contact: `TODO-security-contact`

Please include:
- affected component, file path, and commit or version (`git rev-parse --short HEAD` or `defcon --version`);
- reproduction steps or a minimal proof of concept using placeholder addresses (`198.51.100.216/29`, `example.com`);
- impact assessment (e.g. container escape, log forgery, firewall bypass, secret exposure, privilege escalation).

You will receive an acknowledgement and coordination on a fix and disclosure timeline.

---

## Scope

In scope:
- Host installer and phases (`install.sh`, `preflight.sh`, `phases/*`, `lib/*`, `templates/*`);
- Firewall and bridge-isolation rulesets (`inet edge`, `ip edge_nat`, `bridge isolate`);
- Log pipeline and alerter (`06-logmon`, `components/defcon`, `tools/role-rule-samples.py`, source-binding and forgery resistance);
- Restricted viewer and backup/digest pull paths (`09-viewers` / `vh-view`, `11-backup` / `vh-backup-serve` / `components/backup`, `components/digest`, `lib/sshkeys.py`);
- File integrity and automated updates (`14-integrity` / `vh-aide`, `12-updates` / `vh-ct-update`);
- Role manifest validation, sandboxing, and shipped roles (`lib/roles.py`, `lib/mroles.py`, `roles/*`, `components/*`);
- Secret masking and privacy enforcement (`tools/check-private.py`, `tools/golden-diff.py`).

Out of scope:
- Issues requiring pre-existing host `root` compromise (see [docs/security.md](docs/security.md));
- Upstream vulnerabilities in Debian packages or third-party tools outside vanityhost's configuration, wrappers, or pin enforcement;
- Lab-only test helpers (`lab/*`) when used outside their documented local VM context.

For the full threat model, trust boundaries, controls, and known open items, see
[docs/security.md](docs/security.md).
