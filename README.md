# vps-guard

Read-only, local-first security audit for **one Linux VPS**. Prints prioritized findings with evidence and a fix, then names **ONE FIX TODAY**. No LLM, no network egress, no writes to the host, no root required (checks that need root are skipped with a note).

## Install

Download `vps-guard-x86_64-linux` and `vps-guard-x86_64-linux.sha256` from [Releases](https://github.com/ivanillka/vps-guard/releases). The binary is static, read-only, and needs no root.

```bash
sha256sum -c vps-guard-x86_64-linux.sha256
chmod +x vps-guard-x86_64-linux
mv vps-guard-x86_64-linux ~/.local/bin/vps-guard   # or /usr/local/bin
vps-guard audit
```

For development, `cargo install --path .` also works.

## Usage

```bash
vps-guard audit [--format text|json|md] [--out FILE] \
  [--min-severity info|low|medium|high|critical] \
  [--fail-on none|low|medium|high|critical] \
  [--root DIR] [--checks CSV]

vps-guard list-checks
vps-guard version
```

Defaults: `--format text`, `--min-severity low`, `--fail-on high`.

`--root DIR` prefixes every filesystem read and command mock path (used by tests/fixtures).

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | No findings at or above `--fail-on` |
| 1 | One or more findings at or above `--fail-on` |
| 2 | Usage or I/O error |

## Scoring

| Severity | Weight |
| --- | ---: |
| critical | 100 |
| high | 70 |
| medium | 40 |
| low | 15 |
| info | 5 |

Exposure multipliers: public `1.0`, local `0.6`, unknown `0.8`.  
`score = round(weight * multiplier)`. **ONE FIX TODAY** = first by severity (critical > high > medium > low > info), then score, then id.

## Checks

| ID | Severity | What it looks for |
| --- | --- | --- |
| VG-SSH-001 | high | `PermitRootLogin yes` |
| VG-SSH-002 | high | `PasswordAuthentication yes` |
| VG-SSH-003 | medium | SSH on `0.0.0.0` without firewall limit |
| VG-FW-001 | high | No host firewall active |
| VG-PORT-001 | info/high | Listeners on `0.0.0.0`/`::` (DB ports = high) |
| VG-UPD-001 | medium | unattended-upgrades absent/disabled |
| VG-UPD-002 | low | Pending security updates (update-notifier) |
| VG-USR-001 | critical | Empty password or extra uid 0 |
| VG-USR-002 | medium | `NOPASSWD` sudoers |
| VG-SYS-001 | low | Weak sysctl hardening knobs |
| VG-CRON-001 | high | World-writable cron files |
| VG-DOC-001 | critical | `docker.sock` mounted in a container |
| VG-DOC-002 | high | Privileged container |
| VG-DOC-003 | medium | Host network or `NET_ADMIN` |
| VG-DOC-004 | high | Sensitive port published on `0.0.0.0` |
| VG-DOC-005 | info | Image tagged `:latest` / untagged |
| VG-TLS-001 | high/medium | Cert expiring within 7 / 21 days |
| VG-WEB-001 | high | `.env` / `.git/config` / `.htpasswd` in web roots |
| VG-BAK-001 | medium | Backup missing or older than 7 days |
| VG-SVC-001 | low | World-readable `/etc/crontab` or `/root` |
| VG-ENV-001 | medium | World-readable `.env` under `/opt` or `/home` |

## Footprint

Single static-friendly Rust binary (`lto`, `opt-level = "z"`, `strip`). Release size on this toolchain: **~750 KiB** (`cargo build --release`).

## Constraints

- Subprocesses only: `ss -lntup`, `ufw status`, `systemctl is-active firewalld`, `docker ps` / `docker inspect` (each optional).
- Dependencies: `clap`, `serde`, `serde_json` (no C toolchain).
