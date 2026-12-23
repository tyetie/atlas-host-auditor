# atlas-host-auditor

`atlas-host-auditor` is a zero-dependency, read-only Python CLI that audits Linux host security posture across SSH, UFW, Docker, TLS endpoints, and systemd timers. It ships with an offline `--demo` fixture mode and built-in output redaction so posture reports can be safely shared in reviews, tickets, or CI pipelines without leaking hostnames, IP addresses, or secrets.

## Architecture

```mermaid
flowchart LR
    subgraph Input["Data Sources (Read-Only)"]
        Live["Live Host Collectors - sshd, ufw, docker, TLS, systemctl"]
        Demo["Offline Snapshot - fixtures/sample_host_snapshot.json"]
    end

    subgraph Engine["Posture Check Modules"]
        SSH["checks_ssh_ufw.py - SSH and UFW rules"]
        Docker["checks_docker.py - no-new-privileges, restart, mounts"]
        TLS["checks_tls.py - expiry, protocol, cipher"]
        Timers["checks_timers.py - state, freshness, artifact size"]
    end

    CLI["auditor/cli.py - AuditReport model"]
    Redact["auditor/redaction.py - IP, host, email, key and secret scrubbing"]

    subgraph Output["Report Renderers (auditor/report.py)"]
        MD["Markdown Table and remediation notes"]
        JSON["Sanitized JSON - schema v1.0"]
    end

    Live --> CLI
    Demo --> CLI
    CLI --> SSH & Docker & TLS & Timers
    SSH & Docker & TLS & Timers --> Redact
    Redact --> MD & JSON
```

## Quickstart (`--demo` Mode)

No third-party dependencies or root privileges are required for offline demo mode:

```bash
# Run with Python module entrypoint (default: redacted Markdown to stdout)
python3 -m auditor --demo

# Emit sanitized JSON
python3 -m auditor --demo --format json

# Write both Markdown and JSON to a file
python3 -m auditor --demo --format both --output reports/demo-posture.md

# Run a subset of checks
python3 -m auditor --demo --checks ssh_ufw,docker

# Enforce CI exit code on FAIL findings (exit 1)
python3 -m auditor --demo --fail-on fail
```

When installed editable (`pip install -e ".[dev]"`), invoke the console script directly:

```bash
atlas-host-auditor --demo --format markdown
atlas-host-auditor --demo --format json
```

To inspect an alternate offline snapshot JSON file instead of the bundled fixture:

```bash
python3 -m auditor --snapshot path/to/host_snapshot.json --format markdown
```

## Sample Markdown Posture Report

Generated verbatim from `python3 -m auditor --demo --format markdown` (redaction enabled by default):

- **Host:** `[REDACTED_HOST]`
- **Generated (UTC):** `2026-12-23T12:00:00Z`
- **Mode:** `demo`
- **Redaction:** `enabled`
- **Summary:** 18 PASS | 5 WARN | 8 FAIL | 0 SKIP (Total: 31)

| ID | Category | Severity | Status | Check | Summary |
| --- | --- | --- | --- | --- | --- |
| SSH-001 | ssh | HIGH | PASS | Disable root SSH login | PermitRootLogin is disabled (no). |
| SSH-002 | ssh | HIGH | PASS | Disable SSH password authentication | PasswordAuthentication is disabled (no). |
| SSH-003 | ssh | MEDIUM | PASS | Enable SSH public key authentication | PubkeyAuthentication is enabled (yes). |
| SSH-004 | ssh | LOW | WARN | Limit SSH MaxAuthTries | MaxAuthTries is 6; recommend 4 or fewer. |
| SSH-005 | ssh | LOW | PASS | Disable X11 forwarding | X11Forwarding is disabled (no). |
| SSH-006 | ssh | HIGH | PASS | Block empty passwords and keyboard-interactive auth | PermitEmptyPasswords is no and KbdInteractiveAuthentication is disabled. |
| UFW-001 | ufw | HIGH | PASS | UFW firewall enabled | UFW status is active. |
| UFW-002 | ufw | HIGH | PASS | Default incoming firewall policy | Default incoming policy is deny. |
| UFW-003 | ufw | INFO | PASS | Default outgoing firewall policy | Default outgoing policy is allow (standard host baseline). |
| UFW-004 | ufw | CRITICAL | FAIL | Restrict sensitive ingress rules | Sensitive service(s) exposed to Anywhere: PostgreSQL. |
| DOCKER-001 | docker | HIGH | FAIL | Enforce no-new-privileges | 1/3 container(s) missing no-new-privileges: billing-api. |
| DOCKER-002 | docker | MEDIUM | WARN | Configure container restart policies | 1 container(s) lack explicit restart policy: backup-agent=no. |
| DOCKER-003 | docker | CRITICAL | FAIL | Read-only rootfs and safe bind mounts | 1 writable sensitive mount(s) detected; 1 container(s) have writable rootfs. |
| DOCKER-004 | docker | MEDIUM | WARN | Avoid privileged and root containers | 1 container(s) run as root: backup-agent. |
| TLS-001-01 | tls | MEDIUM | PASS | Certificate expiry ([REDACTED_HOST]:443) | Certificate for [REDACTED_HOST]:443 valid for 68d. |
| TLS-002-01 | tls | HIGH | PASS | TLS protocol ([REDACTED_HOST]:443) | [REDACTED_HOST]:443 negotiated modern protocol TLSv1.3. |
| TLS-003-01 | tls | HIGH | PASS | TLS cipher strength ([REDACTED_HOST]:443) | [REDACTED_HOST]:443 negotiated strong cipher TLS_AES_256_GCM_SHA384. |
| TLS-001-02 | tls | MEDIUM | WARN | Certificate expiry ([REDACTED_HOST]:443) | Certificate for [REDACTED_HOST]:443 expires in 18d (< 30d warning threshold). |
| TLS-002-02 | tls | HIGH | PASS | TLS protocol ([REDACTED_HOST]:443) | [REDACTED_HOST]:443 negotiated modern protocol TLSv1.2. |
| TLS-003-02 | tls | HIGH | PASS | TLS cipher strength ([REDACTED_HOST]:443) | [REDACTED_HOST]:443 negotiated strong cipher ECDHE-RSA-AES128-GCM-SHA256. |
| TLS-001-03 | tls | CRITICAL | FAIL | Certificate expiry ([REDACTED_HOST]:8443) | Certificate for [REDACTED_HOST]:8443 expires in 4d (< 7d). |
| TLS-002-03 | tls | HIGH | FAIL | TLS protocol ([REDACTED_HOST]:8443) | [REDACTED_HOST]:8443 negotiated deprecated protocol TLSv1.1. |
| TLS-003-03 | tls | HIGH | FAIL | TLS cipher strength ([REDACTED_HOST]:8443) | [REDACTED_HOST]:8443 negotiated weak cipher DES-CBC3-SHA. |
| TIMER-001-01 | timers | MEDIUM | PASS | Timer state (restic-backup.timer) | restic-backup.timer is active with last result 'success'. |
| TIMER-002-01 | timers | MEDIUM | PASS | Backup/job freshness (restic-backup.timer) | restic-backup.timer ran 4.0h ago (within 24h threshold). |
| TIMER-003-01 | timers | LOW | PASS | Backup artifact size (restic-backup.timer) | restic-backup.timer backup artifact is non-empty (482910208 bytes). |
| TIMER-001-02 | timers | MEDIUM | PASS | Timer state (pg-dump-backup.timer) | pg-dump-backup.timer is active with last result 'success'. |
| TIMER-002-02 | timers | MEDIUM | WARN | Backup/job freshness (pg-dump-backup.timer) | pg-dump-backup.timer is slightly stale (30.0h > 24h threshold). |
| TIMER-003-02 | timers | LOW | PASS | Backup artifact size (pg-dump-backup.timer) | pg-dump-backup.timer backup artifact is non-empty (104857600 bytes). |
| TIMER-001-03 | timers | HIGH | FAIL | Timer state (certbot-renew.timer) | certbot-renew.timer last run result is 'exit-code'. |
| TIMER-002-03 | timers | CRITICAL | FAIL | Backup/job freshness (certbot-renew.timer) | certbot-renew.timer is overdue (81.0h > 24h threshold). |

The full CLI output also appends a **Remediation Notes** section covering every `WARN` and `FAIL` finding.

## Live Read-Only Usage

Live mode invokes only read-only inspection commands (`shell=False`, explicit executable lookup, timeouts) and never modifies host configuration:

```bash
python3 -m auditor --target example.org:443 --format markdown
python3 -m auditor --checks ssh_ufw,docker,timers --backup-max-age-hours 24 --format json
```

Useful flags:

- `--tls-warn-days` / `--tls-fail-days` — certificate expiry thresholds (defaults: `30` / `7`)
- `--backup-max-age-hours` — default staleness threshold for systemd timers (default: `24`)
- `--fail-on {none,fail,warn}` — optional non-zero exit code for CI gating (default: `none`)
- `--no-redact` — opt out of built-in output redaction (not recommended for shared reports)

## Built-In Redaction

Redaction runs by default before rendering Markdown or JSON and leaves input structures unmodified. It scrubs:

- Non-loopback IPv4 and IPv6 addresses (preserving CIDR prefixes and loopback/wildcard literals)
- Hostnames and FQDNs, including the audited host name
- Email addresses and `/home/<user>` path usernames
- Private key blocks, `Bearer`/`Basic` tokens, inline `key=value` secrets, and sensitive dictionary keys

## Repository Layout

| Path | Responsibility |
| --- | --- |
| `auditor/checks_ssh_ufw.py` | SSH daemon hardening and UFW firewall posture checks |
| `auditor/checks_docker.py` | Container `no-new-privileges`, restart policies, rootfs/mount, and privilege checks |
| `auditor/checks_tls.py` | TLS certificate expiry thresholds, protocol versions, and cipher checks |
| `auditor/checks_timers.py` | Systemd timer state, backup freshness, and artifact size checks |
| `auditor/redaction.py` | Recursive redaction helpers for strings, lists, and dicts |
| `auditor/report.py` | Markdown table and sanitized JSON report renderers |
| `auditor/cli.py` | Argument parsing, orchestration, and exit-code gating |
| `fixtures/sample_host_snapshot.json` | Offline demo host snapshot with synthetic RFC 5737 addresses |
| `tests/test_auditor.py` | `unittest` suite compatible with both `unittest` and `pytest` |
| `.github/workflows/ci.yml` | Least-privilege CI running `pytest`, `bandit`, and `trivy fs`/secret scans |

## Testing & CI

```bash
python3 -m unittest discover -s tests -v
pytest -v
bandit -c pyproject.toml -r auditor -ll
trivy fs --scanners vuln,misconfig,secret --exit-code 1 --severity HIGH,CRITICAL .
```

GitHub Actions ([.github/workflows/ci.yml](.github/workflows/ci.yml)) runs `pytest`, `bandit`, and `trivy fs` (including secret scanning) on every push to `main` and pull request.
