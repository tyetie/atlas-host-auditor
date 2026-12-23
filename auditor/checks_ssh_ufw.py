"""Read-only SSH and UFW posture summary checks."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from auditor._exec import run_readonly_command
from auditor.models import CheckResult

SENSITIVE_PUBLIC_PORTS = {
    23: "Telnet",
    2375: "Docker daemon (unencrypted)",
    2376: "Docker daemon (TLS)",
    3306: "MySQL",
    5432: "PostgreSQL",
    6379: "Redis",
    27017: "MongoDB",
}

SSH_PORT = 22


def _normalize_bool_setting(value: Any) -> str | None:
    if value is None:
        return None
    if isinstance(value, bool):
        return "yes" if value else "no"
    return str(value).strip().lower()


def _parse_sshd_output(text: str) -> dict[str, Any]:
    config: dict[str, Any] = {}
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(None, 1)
        if len(parts) != 2:
            continue
        key, value = parts[0].lower(), parts[1].strip()
        if key in {"maxauthtries", "port", "logingracetime"}:
            try:
                config[key] = int(value)
                continue
            except ValueError:
                pass
        config[key] = value
    return config


def _parse_sshd_config_file(path: Path = Path("/etc/ssh/sshd_config")) -> dict[str, Any]:
    if not path.is_file():
        return {}
    try:
        return _parse_sshd_output(path.read_text(encoding="utf-8", errors="replace"))
    except OSError:
        return {}


def _parse_ufw_status(text: str) -> dict[str, Any]:
    status = "unknown"
    default_incoming = "unknown"
    default_outgoing = "unknown"
    rules: list[dict[str, Any]] = []

    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        lower = line.lower()
        if lower.startswith("status:"):
            status = lower.split(":", 1)[1].strip()
        elif lower.startswith("default:"):
            inc_match = re.search(r"([a-z]+)\s*\(incoming\)", lower)
            out_match = re.search(r"([a-z]+)\s*\(outgoing\)", lower)
            if inc_match:
                default_incoming = inc_match.group(1)
            if out_match:
                default_outgoing = out_match.group(1)
        elif re.match(r"^(?:\d+|[a-z0-9._/-]+)\s+(?:ALLOW|DENY|REJECT|LIMIT)\b", line, re.IGNORECASE):
            parts = re.split(r"\s{2,}", line)
            if len(parts) >= 3:
                to_field, action_field, from_field = parts[0], parts[1], parts[2]
            else:
                tokens = line.split()
                to_field = tokens[0]
                action_field = tokens[1] if len(tokens) > 1 else ""
                from_field = " ".join(tokens[2:]) if len(tokens) > 2 else "Anywhere"
            rules.append({"to": to_field, "action": action_field, "from": from_field})

    return {
        "status": status,
        "default_incoming": default_incoming,
        "default_outgoing": default_outgoing,
        "rules": rules,
    }


def collect_ssh_ufw_snapshot() -> dict[str, Any]:
    """Collect read-only SSH and UFW posture data from the local host."""
    ssh_res = run_readonly_command(["sshd", "-T"])
    if ssh_res.ok and ssh_res.stdout.strip():
        ssh_data: dict[str, Any] = _parse_sshd_output(ssh_res.stdout)
        ssh_data["_source"] = "sshd -T"
    else:
        parsed = _parse_sshd_config_file()
        if parsed:
            ssh_data = parsed
            ssh_data["_source"] = "/etc/ssh/sshd_config"
        else:
            ssh_data = {"_unavailable": ssh_res.error or "sshd configuration unreadable"}

    ufw_res = run_readonly_command(["ufw", "status", "verbose"])
    if ufw_res.ok and ufw_res.stdout.strip():
        ufw_data: dict[str, Any] = _parse_ufw_status(ufw_res.stdout)
        ufw_data["_source"] = "ufw status verbose"
    else:
        ufw_data = {"_unavailable": ufw_res.error or "ufw unavailable or requires privileges"}

    return {"ssh": ssh_data, "ufw": ufw_data}


def _normalize_ssh_keys(ssh_cfg: dict[str, Any]) -> dict[str, Any]:
    return {str(k).lower(): v for k, v in ssh_cfg.items()}


def evaluate_ssh_posture(ssh_cfg: dict[str, Any] | None) -> list[CheckResult]:
    """Evaluate SSH daemon configuration posture."""
    if not ssh_cfg or ssh_cfg.get("_unavailable"):
        reason = ssh_cfg.get("_unavailable", "No SSH snapshot data provided") if ssh_cfg else "No SSH snapshot data provided"
        return [
            CheckResult(
                check_id="SSH-000",
                category="ssh",
                title="SSH configuration availability",
                status="SKIP",
                severity="INFO",
                summary=f"SSH posture checks skipped: {reason}.",
                remediation="Run as a user permitted to read sshd -T or provide an offline snapshot.",
            )
        ]

    cfg = _normalize_ssh_keys(ssh_cfg)
    results: list[CheckResult] = []

    permit_root = _normalize_bool_setting(cfg.get("permitrootlogin"))
    if permit_root == "no":
        results.append(
            CheckResult(
                check_id="SSH-001",
                category="ssh",
                title="Disable root SSH login",
                status="PASS",
                severity="HIGH",
                summary="PermitRootLogin is disabled (no).",
                evidence={"setting": "PermitRootLogin", "value": permit_root},
            )
        )
    elif permit_root in {"prohibit-password", "without-password", "forced-commands-only"}:
        results.append(
            CheckResult(
                check_id="SSH-001",
                category="ssh",
                title="Disable root SSH login",
                status="WARN",
                severity="MEDIUM",
                summary=f"PermitRootLogin is set to {permit_root}; prefer 'no'.",
                evidence={"setting": "PermitRootLogin", "value": permit_root},
                remediation="Set 'PermitRootLogin no' in sshd_config and use sudo from a named account.",
            )
        )
    else:
        results.append(
            CheckResult(
                check_id="SSH-001",
                category="ssh",
                title="Disable root SSH login",
                status="FAIL",
                severity="HIGH",
                summary=f"PermitRootLogin is {permit_root or 'unset'} (root password login may be permitted).",
                evidence={"setting": "PermitRootLogin", "value": permit_root or "unset"},
                remediation="Set 'PermitRootLogin no' in sshd_config.",
            )
        )

    password_auth = _normalize_bool_setting(cfg.get("passwordauthentication"))
    if password_auth == "no":
        results.append(
            CheckResult(
                check_id="SSH-002",
                category="ssh",
                title="Disable SSH password authentication",
                status="PASS",
                severity="HIGH",
                summary="PasswordAuthentication is disabled (no).",
                evidence={"setting": "PasswordAuthentication", "value": password_auth},
            )
        )
    else:
        results.append(
            CheckResult(
                check_id="SSH-002",
                category="ssh",
                title="Disable SSH password authentication",
                status="FAIL",
                severity="HIGH",
                summary=f"PasswordAuthentication is {password_auth or 'unset'}.",
                evidence={"setting": "PasswordAuthentication", "value": password_auth or "unset"},
                remediation="Set 'PasswordAuthentication no' after confirming key-based access.",
            )
        )

    pubkey_auth = _normalize_bool_setting(cfg.get("pubkeyauthentication"))
    if pubkey_auth == "yes":
        results.append(
            CheckResult(
                check_id="SSH-003",
                category="ssh",
                title="Enable SSH public key authentication",
                status="PASS",
                severity="MEDIUM",
                summary="PubkeyAuthentication is enabled (yes).",
                evidence={"setting": "PubkeyAuthentication", "value": pubkey_auth},
            )
        )
    else:
        results.append(
            CheckResult(
                check_id="SSH-003",
                category="ssh",
                title="Enable SSH public key authentication",
                status="FAIL",
                severity="MEDIUM",
                summary=f"PubkeyAuthentication is {pubkey_auth or 'unset'}.",
                evidence={"setting": "PubkeyAuthentication", "value": pubkey_auth or "unset"},
                remediation="Set 'PubkeyAuthentication yes' in sshd_config.",
            )
        )

    raw_tries = cfg.get("maxauthtries")
    max_tries: int | None = None
    if raw_tries is not None:
        try:
            max_tries = int(raw_tries)
        except (TypeError, ValueError):
            max_tries = None

    if max_tries is not None and max_tries <= 4:
        results.append(
            CheckResult(
                check_id="SSH-004",
                category="ssh",
                title="Limit SSH MaxAuthTries",
                status="PASS",
                severity="LOW",
                summary=f"MaxAuthTries is {max_tries} (<= 4).",
                evidence={"setting": "MaxAuthTries", "value": max_tries},
            )
        )
    elif max_tries is not None and max_tries <= 6:
        results.append(
            CheckResult(
                check_id="SSH-004",
                category="ssh",
                title="Limit SSH MaxAuthTries",
                status="WARN",
                severity="LOW",
                summary=f"MaxAuthTries is {max_tries}; recommend 4 or fewer.",
                evidence={"setting": "MaxAuthTries", "value": max_tries},
                remediation="Lower MaxAuthTries to 3 or 4 in sshd_config.",
            )
        )
    else:
        results.append(
            CheckResult(
                check_id="SSH-004",
                category="ssh",
                title="Limit SSH MaxAuthTries",
                status="FAIL",
                severity="MEDIUM",
                summary=f"MaxAuthTries is {raw_tries if raw_tries is not None else 'unset'} (expected <= 4).",
                evidence={"setting": "MaxAuthTries", "value": raw_tries if raw_tries is not None else "unset"},
                remediation="Set 'MaxAuthTries 4' (or lower) in sshd_config.",
            )
        )

    x11 = _normalize_bool_setting(cfg.get("x11forwarding"))
    if x11 == "no":
        results.append(
            CheckResult(
                check_id="SSH-005",
                category="ssh",
                title="Disable X11 forwarding",
                status="PASS",
                severity="LOW",
                summary="X11Forwarding is disabled (no).",
                evidence={"setting": "X11Forwarding", "value": x11},
            )
        )
    else:
        results.append(
            CheckResult(
                check_id="SSH-005",
                category="ssh",
                title="Disable X11 forwarding",
                status="WARN",
                severity="LOW",
                summary=f"X11Forwarding is {x11 or 'unset'}.",
                evidence={"setting": "X11Forwarding", "value": x11 or "unset"},
                remediation="Set 'X11Forwarding no' unless interactive X11 forwarding is required.",
            )
        )

    empty_pw = _normalize_bool_setting(cfg.get("permitemptypasswords"))
    kbd_interactive = _normalize_bool_setting(cfg.get("kbdinteractiveauthentication"))
    if empty_pw == "no" and kbd_interactive in {"no", None}:
        results.append(
            CheckResult(
                check_id="SSH-006",
                category="ssh",
                title="Block empty passwords and keyboard-interactive auth",
                status="PASS",
                severity="HIGH",
                summary="PermitEmptyPasswords is no and KbdInteractiveAuthentication is disabled.",
                evidence={
                    "PermitEmptyPasswords": empty_pw,
                    "KbdInteractiveAuthentication": kbd_interactive or "unset",
                },
            )
        )
    else:
        results.append(
            CheckResult(
                check_id="SSH-006",
                category="ssh",
                title="Block empty passwords and keyboard-interactive auth",
                status="FAIL" if empty_pw == "yes" else "WARN",
                severity="HIGH" if empty_pw == "yes" else "MEDIUM",
                summary=(
                    f"PermitEmptyPasswords={empty_pw or 'unset'}, "
                    f"KbdInteractiveAuthentication={kbd_interactive or 'unset'}."
                ),
                evidence={
                    "PermitEmptyPasswords": empty_pw or "unset",
                    "KbdInteractiveAuthentication": kbd_interactive or "unset",
                },
                remediation="Set 'PermitEmptyPasswords no' and 'KbdInteractiveAuthentication no' in sshd_config.",
            )
        )

    return results


def _extract_port(to_field: str) -> int | None:
    match = re.match(r"^(\d+)(?:/(?:tcp|udp))?\b", str(to_field).strip(), re.IGNORECASE)
    if not match:
        return None
    return int(match.group(1))


def evaluate_ufw_posture(ufw_cfg: dict[str, Any] | None) -> list[CheckResult]:
    """Evaluate UFW firewall posture and overly broad ingress rules."""
    if not ufw_cfg or ufw_cfg.get("_unavailable"):
        reason = ufw_cfg.get("_unavailable", "No UFW snapshot data provided") if ufw_cfg else "No UFW snapshot data provided"
        return [
            CheckResult(
                check_id="UFW-000",
                category="ufw",
                title="UFW firewall availability",
                status="SKIP",
                severity="INFO",
                summary=f"UFW posture checks skipped: {reason}.",
                remediation="Run with privileges to inspect 'ufw status verbose' or provide an offline snapshot.",
            )
        ]

    results: list[CheckResult] = []
    status = str(ufw_cfg.get("status", "unknown")).strip().lower()
    if status == "active":
        results.append(
            CheckResult(
                check_id="UFW-001",
                category="ufw",
                title="UFW firewall enabled",
                status="PASS",
                severity="HIGH",
                summary="UFW status is active.",
                evidence={"status": status},
            )
        )
    else:
        results.append(
            CheckResult(
                check_id="UFW-001",
                category="ufw",
                title="UFW firewall enabled",
                status="FAIL",
                severity="HIGH",
                summary=f"UFW status is {status} (expected active).",
                evidence={"status": status},
                remediation="Enable UFW after reviewing SSH allow rules.",
            )
        )

    default_in = str(ufw_cfg.get("default_incoming", "unknown")).strip().lower()
    if default_in in {"deny", "reject"}:
        results.append(
            CheckResult(
                check_id="UFW-002",
                category="ufw",
                title="Default incoming firewall policy",
                status="PASS",
                severity="HIGH",
                summary=f"Default incoming policy is {default_in}.",
                evidence={"default_incoming": default_in},
            )
        )
    else:
        results.append(
            CheckResult(
                check_id="UFW-002",
                category="ufw",
                title="Default incoming firewall policy",
                status="FAIL",
                severity="HIGH",
                summary=f"Default incoming policy is {default_in} (expected deny or reject).",
                evidence={"default_incoming": default_in},
                remediation="Set default incoming policy to deny ('ufw default deny incoming').",
            )
        )

    default_out = str(ufw_cfg.get("default_outgoing", "unknown")).strip().lower()
    if default_out in {"deny", "reject"}:
        out_status, out_summary = "PASS", f"Default outgoing policy is restricted ({default_out})."
    elif default_out == "allow":
        out_status, out_summary = "PASS", "Default outgoing policy is allow (standard host baseline)."
    else:
        out_status, out_summary = "WARN", f"Default outgoing policy is {default_out}."

    results.append(
        CheckResult(
            check_id="UFW-003",
            category="ufw",
            title="Default outgoing firewall policy",
            status=out_status,
            severity="INFO",
            summary=out_summary,
            evidence={"default_outgoing": default_out},
        )
    )

    rules = ufw_cfg.get("rules", []) or []
    risky_rules: list[dict[str, Any]] = []
    unrestricted_ssh: list[dict[str, Any]] = []
    for rule in rules:
        action = str(rule.get("action", "")).upper()
        src = str(rule.get("from", "")).strip()
        to_field = str(rule.get("to", "")).strip()
        if "IN" not in action and "OUT" in action:
            continue
        is_anywhere = src.lower().startswith("anywhere")
        port = _extract_port(to_field)

        if port in SENSITIVE_PUBLIC_PORTS and "ALLOW" in action and is_anywhere:
            risky_rules.append({
                "to": to_field,
                "action": action,
                "from": src,
                "service": SENSITIVE_PUBLIC_PORTS[port],
            })
        elif port == SSH_PORT and "ALLOW" in action and "LIMIT" not in action and is_anywhere:
            unrestricted_ssh.append({"to": to_field, "action": action, "from": src})

    if risky_rules:
        services = ", ".join(sorted({r["service"] for r in risky_rules}))
        results.append(
            CheckResult(
                check_id="UFW-004",
                category="ufw",
                title="Restrict sensitive ingress rules",
                status="FAIL",
                severity="CRITICAL",
                summary=f"Sensitive service(s) exposed to Anywhere: {services}.",
                evidence={"risky_rules": risky_rules, "rule_count": len(rules)},
                remediation="Restrict database, cache, and Docker daemon ports to private CIDRs or remove public allow rules.",
            )
        )
    elif unrestricted_ssh:
        results.append(
            CheckResult(
                check_id="UFW-004",
                category="ufw",
                title="Restrict sensitive ingress rules",
                status="WARN",
                severity="MEDIUM",
                summary="SSH port 22 allows Anywhere without rate limiting (LIMIT).",
                evidence={"unrestricted_ssh": unrestricted_ssh, "rule_count": len(rules)},
                remediation="Restrict SSH ingress to trusted admin CIDRs or use 'ufw limit 22/tcp'.",
            )
        )
    else:
        results.append(
            CheckResult(
                check_id="UFW-004",
                category="ufw",
                title="Restrict sensitive ingress rules",
                status="PASS",
                severity="HIGH",
                summary=f"No overly broad allow rules detected across {len(rules)} UFW rule(s).",
                evidence={"rule_count": len(rules)},
            )
        )

    return results


def run_checks(snapshot: dict[str, Any] | None = None) -> list[CheckResult]:
    """Run SSH and UFW posture checks from a snapshot or live host inspection."""
    data = snapshot if snapshot is not None else collect_ssh_ufw_snapshot()
    return [
        *evaluate_ssh_posture(data.get("ssh")),
        *evaluate_ufw_posture(data.get("ufw")),
    ]
