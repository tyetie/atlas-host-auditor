"""Read-only systemd timer and backup freshness posture checks."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any

from auditor._exec import run_readonly_command
from auditor.models import CheckResult


def _parse_timestamp(raw: Any) -> datetime | None:
    if raw is None or raw == "" or raw == 0:
        return None
    if isinstance(raw, (int, float)):
        # systemd JSON emits microseconds since epoch for timestamps
        value = float(raw)
        if value > 1e12:
            value /= 1_000_000.0
        return datetime.fromtimestamp(value, tz=timezone.utc)
    if isinstance(raw, str):
        try:
            parsed = datetime.fromisoformat(raw.strip().replace("Z", "+00:00"))
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=timezone.utc)
            return parsed.astimezone(timezone.utc)
        except ValueError:
            return None
    return None


def collect_timers_snapshot() -> dict[str, Any]:
    """Collect systemd timer metadata using read-only systemctl commands."""
    res = run_readonly_command(["systemctl", "list-timers", "--all", "--output=json"])
    if not res.ok:
        return {"_unavailable": res.error or "systemctl unavailable"}

    try:
        raw_timers = json.loads(res.stdout)
    except json.JSONDecodeError as exc:
        return {"_unavailable": f"Failed to parse systemctl output: {exc}"}

    timers: list[dict[str, Any]] = []
    for entry in raw_timers:
        unit = str(entry.get("unit", ""))
        activates = str(entry.get("activates", ""))
        last_ts = _parse_timestamp(entry.get("last"))
        next_ts = _parse_timestamp(entry.get("next"))

        result = "unknown"
        active_state = "active" if next_ts is not None else "inactive"
        if activates:
            show_res = run_readonly_command(
                ["systemctl", "show", activates, "--property=Result", "--value"]
            )
            if show_res.ok and show_res.stdout.strip():
                result = show_res.stdout.strip()

        timers.append(
            {
                "unit": unit,
                "active": active_state == "active",
                "last_run": last_ts.isoformat() if last_ts else None,
                "next_run": next_ts.isoformat() if next_ts else None,
                "last_result": result,
            }
        )
    return {"timers": timers}


def evaluate_timers_posture(
    timers_data: dict[str, Any] | list[dict[str, Any]] | None,
    *,
    default_max_age_hours: float = 24.0,
    reference_time: datetime | None = None,
) -> list[CheckResult]:
    """Evaluate systemd timer health, last run outcome, and backup freshness."""
    if isinstance(timers_data, list):
        timers = timers_data
    elif isinstance(timers_data, dict):
        if timers_data.get("_unavailable"):
            return [
                CheckResult(
                    check_id="TIMER-000",
                    category="timers",
                    title="Systemd timer availability",
                    status="SKIP",
                    severity="INFO",
                    summary=f"Timer checks skipped: {timers_data['_unavailable']}.",
                    remediation="Run on a systemd host or provide an offline snapshot.",
                )
            ]
        timers = timers_data.get("timers", []) or []
    else:
        return [
            CheckResult(
                check_id="TIMER-000",
                category="timers",
                title="Systemd timer availability",
                status="SKIP",
                severity="INFO",
                summary="Timer checks skipped: no snapshot data provided.",
            )
        ]

    if not timers:
        return [
            CheckResult(
                check_id="TIMER-000",
                category="timers",
                title="Systemd timers present",
                status="SKIP",
                severity="INFO",
                summary="No systemd timers or backup jobs configured for evaluation.",
            )
        ]

    now = (reference_time or datetime.now(timezone.utc)).astimezone(timezone.utc)
    results: list[CheckResult] = []

    for idx, item in enumerate(timers, start=1):
        unit = str(item.get("unit", f"timer-{idx}"))
        active = bool(item.get("active", False))
        last_result = str(item.get("last_result", "unknown")).strip().lower()
        max_age_hours = float(item.get("max_age_hours", default_max_age_hours))
        last_run = _parse_timestamp(item.get("last_run"))

        # 1. Timer active state & last result
        if not active:
            results.append(
                CheckResult(
                    check_id=f"TIMER-001-{idx:02d}",
                    category="timers",
                    title=f"Timer state ({unit})",
                    status="FAIL",
                    severity="HIGH",
                    summary=f"{unit} is inactive or disabled.",
                    evidence={"unit": unit, "active": active, "last_result": last_result},
                    remediation=f"Inspect and enable timer with 'systemctl status {unit}'.",
                )
            )
        elif last_result not in {"success", "ok", "unknown", ""}:
            results.append(
                CheckResult(
                    check_id=f"TIMER-001-{idx:02d}",
                    category="timers",
                    title=f"Timer state ({unit})",
                    status="FAIL",
                    severity="HIGH",
                    summary=f"{unit} last run result is '{last_result}'.",
                    evidence={"unit": unit, "active": active, "last_result": last_result},
                    remediation=f"Review service logs via 'journalctl -u {unit.replace('.timer', '.service')}'.",
                )
            )
        else:
            results.append(
                CheckResult(
                    check_id=f"TIMER-001-{idx:02d}",
                    category="timers",
                    title=f"Timer state ({unit})",
                    status="PASS",
                    severity="MEDIUM",
                    summary=f"{unit} is active with last result '{last_result or 'unknown'}'.",
                    evidence={"unit": unit, "active": active, "last_result": last_result},
                )
            )

        # 2. Freshness check
        if last_run is None:
            results.append(
                CheckResult(
                    check_id=f"TIMER-002-{idx:02d}",
                    category="timers",
                    title=f"Backup/job freshness ({unit})",
                    status="FAIL",
                    severity="HIGH",
                    summary=f"{unit} has no recorded last run timestamp.",
                    evidence={"unit": unit, "max_age_hours": max_age_hours},
                    remediation="Confirm the timer has executed at least once and logs timestamps.",
                )
            )
        else:
            age_hours = round(max(0.0, (now - last_run).total_seconds() / 3600.0), 2)
            if age_hours <= max_age_hours:
                results.append(
                    CheckResult(
                        check_id=f"TIMER-002-{idx:02d}",
                        category="timers",
                        title=f"Backup/job freshness ({unit})",
                        status="PASS",
                        severity="MEDIUM",
                        summary=f"{unit} ran {age_hours:.1f}h ago (within {max_age_hours:.0f}h threshold).",
                        evidence={"unit": unit, "age_hours": age_hours, "max_age_hours": max_age_hours},
                    )
                )
            elif age_hours <= max_age_hours * 1.5:
                results.append(
                    CheckResult(
                        check_id=f"TIMER-002-{idx:02d}",
                        category="timers",
                        title=f"Backup/job freshness ({unit})",
                        status="WARN",
                        severity="MEDIUM",
                        summary=f"{unit} is slightly stale ({age_hours:.1f}h > {max_age_hours:.0f}h threshold).",
                        evidence={"unit": unit, "age_hours": age_hours, "max_age_hours": max_age_hours},
                        remediation=f"Check why {unit} missed its schedule and verify recent output.",
                    )
                )
            else:
                results.append(
                    CheckResult(
                        check_id=f"TIMER-002-{idx:02d}",
                        category="timers",
                        title=f"Backup/job freshness ({unit})",
                        status="FAIL",
                        severity="CRITICAL",
                        summary=f"{unit} is overdue ({age_hours:.1f}h > {max_age_hours:.0f}h threshold).",
                        evidence={"unit": unit, "age_hours": age_hours, "max_age_hours": max_age_hours},
                        remediation=f"Investigate failed or stalled runs for {unit} and confirm backup integrity.",
                    )
                )

        # 3. Optional backup artifact size validation
        if "backup_size_bytes" in item and item["backup_size_bytes"] is not None:
            size_bytes = int(item["backup_size_bytes"])
            if size_bytes <= 0:
                results.append(
                    CheckResult(
                        check_id=f"TIMER-003-{idx:02d}",
                        category="timers",
                        title=f"Backup artifact size ({unit})",
                        status="FAIL",
                        severity="CRITICAL",
                        summary=f"{unit} produced an empty backup artifact ({size_bytes} bytes).",
                        evidence={"unit": unit, "backup_size_bytes": size_bytes},
                        remediation="Inspect backup command output and verify destination storage.",
                    )
                )
            else:
                results.append(
                    CheckResult(
                        check_id=f"TIMER-003-{idx:02d}",
                        category="timers",
                        title=f"Backup artifact size ({unit})",
                        status="PASS",
                        severity="LOW",
                        summary=f"{unit} backup artifact is non-empty ({size_bytes} bytes).",
                        evidence={"unit": unit, "backup_size_bytes": size_bytes},
                    )
                )

    return results


def run_checks(
    snapshot: dict[str, Any] | None = None,
    *,
    default_max_age_hours: float = 24.0,
    reference_time: datetime | None = None,
) -> list[CheckResult]:
    """Run systemd timer and backup freshness checks."""
    if snapshot is not None:
        ref = reference_time or _parse_timestamp(snapshot.get("reference_time") or snapshot.get("generated_at"))
        return evaluate_timers_posture(
            snapshot.get("timers"),
            default_max_age_hours=default_max_age_hours,
            reference_time=ref,
        )
    return evaluate_timers_posture(
        collect_timers_snapshot(),
        default_max_age_hours=default_max_age_hours,
        reference_time=reference_time,
    )
