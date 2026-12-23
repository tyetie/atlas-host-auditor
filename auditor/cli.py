"""Command-line interface for atlas-host-auditor."""

from __future__ import annotations

import argparse
import json
import socket
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Sequence

from auditor import __version__
from auditor import checks_docker, checks_ssh_ufw, checks_timers, checks_tls
from auditor.models import AuditReport, CheckResult
from auditor.report import render_json, render_markdown, write_output

VALID_CHECK_GROUPS = ("ssh_ufw", "docker", "tls", "timers")


def default_demo_snapshot_path() -> Path:
    """Locate the bundled offline demo fixture snapshot."""
    return Path(__file__).resolve().parent.parent / "fixtures" / "sample_host_snapshot.json"


def load_snapshot(path: Path) -> dict[str, Any]:
    """Load an offline JSON host snapshot from disk."""
    raw = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError(f"Snapshot at {path} must be a JSON object.")
    return raw


def _parse_check_selection(raw_checks: str) -> list[str]:
    tokens = [part.strip().lower() for part in raw_checks.split(",") if part.strip()]
    if not tokens or "all" in tokens:
        return list(VALID_CHECK_GROUPS)
    unknown = [tok for tok in tokens if tok not in VALID_CHECK_GROUPS]
    if unknown:
        raise ValueError(f"Unknown check group(s): {', '.join(unknown)}. Valid: all, {', '.join(VALID_CHECK_GROUPS)}")
    seen: list[str] = []
    for tok in tokens:
        if tok not in seen:
            seen.append(tok)
    return seen


def run_audit(
    *,
    snapshot: dict[str, Any] | None = None,
    mode: str = "live",
    selected_checks: Sequence[str] = VALID_CHECK_GROUPS,
    tls_targets: list[str] | None = None,
    tls_warn_days: int = 30,
    tls_fail_days: int = 7,
    backup_max_age_hours: float = 24.0,
    redact: bool = True,
) -> AuditReport:
    """Execute selected read-only posture checks and assemble an AuditReport."""
    results: list[CheckResult] = []

    if "ssh_ufw" in selected_checks:
        results.extend(checks_ssh_ufw.run_checks(snapshot))
    if "docker" in selected_checks:
        results.extend(checks_docker.run_checks(snapshot))
    if "tls" in selected_checks:
        results.extend(
            checks_tls.run_checks(
                snapshot,
                targets=tls_targets,
                warn_days=tls_warn_days,
                fail_days=tls_fail_days,
            )
        )
    if "timers" in selected_checks:
        results.extend(
            checks_timers.run_checks(
                snapshot,
                default_max_age_hours=backup_max_age_hours,
            )
        )

    if snapshot is not None:
        host = str(snapshot.get("host", "snapshot-host"))
        generated_at = str(
            snapshot.get("generated_at")
            or snapshot.get("reference_time")
            or datetime.now(timezone.utc).isoformat()
        )
    else:
        host = socket.gethostname() or "unknown"
        generated_at = datetime.now(timezone.utc).isoformat()

    return AuditReport(
        host=host,
        generated_at=generated_at,
        mode=mode,
        redaction_applied=redact,
        results=results,
        tool_version=__version__,
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="atlas-host-auditor",
        description="Read-only host security posture reporting CLI with offline --demo mode and built-in redaction.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    source_group = parser.add_mutually_exclusive_group()
    source_group.add_argument(
        "--demo",
        action="store_true",
        help="Run offline against fixtures/sample_host_snapshot.json.",
    )
    source_group.add_argument(
        "--snapshot",
        type=Path,
        help="Run offline against a specified host snapshot JSON file.",
    )
    parser.add_argument(
        "--format",
        choices=("markdown", "json", "both"),
        default="markdown",
        help="Report output format (default: markdown).",
    )
    parser.add_argument(
        "--output",
        type=Path,
        help="Optional file path to write the rendered report (default: stdout).",
    )
    parser.add_argument(
        "--checks",
        default="all",
        help="Comma-separated check groups: all, ssh_ufw, docker, tls, timers (default: all).",
    )
    parser.add_argument(
        "--target",
        action="append",
        dest="targets",
        default=[],
        help="TLS target host:port for live mode (may be repeated).",
    )
    parser.add_argument(
        "--tls-warn-days",
        type=int,
        default=30,
        help="Days remaining threshold for TLS certificate WARN (default: 30).",
    )
    parser.add_argument(
        "--tls-fail-days",
        type=int,
        default=7,
        help="Days remaining threshold for TLS certificate FAIL (default: 7).",
    )
    parser.add_argument(
        "--backup-max-age-hours",
        type=float,
        default=24.0,
        help="Default max backup/timer age in hours before staleness alert (default: 24).",
    )
    parser.add_argument(
        "--no-redact",
        action="store_true",
        help="Disable built-in output redaction (not recommended for shared reports).",
    )
    parser.add_argument(
        "--fail-on",
        choices=("none", "fail", "warn"),
        default="none",
        help="Exit non-zero if checks meet threshold: none, fail, or warn (default: none).",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        selected_checks = _parse_check_selection(args.checks)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    if args.tls_fail_days < 0 or args.tls_warn_days < args.tls_fail_days:
        print("error: --tls-warn-days must be >= --tls-fail-days >= 0", file=sys.stderr)
        return 2

    snapshot: dict[str, Any] | None = None
    mode = "live"
    if args.demo or args.snapshot is not None:
        snapshot_path = default_demo_snapshot_path() if args.demo else args.snapshot
        mode = "demo" if args.demo else "snapshot"
        try:
            snapshot = load_snapshot(snapshot_path)
        except (OSError, json.JSONDecodeError, ValueError) as exc:
            print(f"error: failed to load snapshot '{snapshot_path}': {exc}", file=sys.stderr)
            return 2

    redact = not args.no_redact
    report = run_audit(
        snapshot=snapshot,
        mode=mode,
        selected_checks=selected_checks,
        tls_targets=args.targets or None,
        tls_warn_days=args.tls_warn_days,
        tls_fail_days=args.tls_fail_days,
        backup_max_age_hours=args.backup_max_age_hours,
        redact=redact,
    )

    if args.format == "markdown":
        rendered = render_markdown(report, redact=redact)
    elif args.format == "json":
        rendered = render_json(report, redact=redact)
    else:
        rendered = (
            render_markdown(report, redact=redact)
            + "\n---\n\n```json\n"
            + render_json(report, redact=redact)
            + "```\n"
        )

    if args.output is not None:
        write_output(rendered, args.output)
    else:
        sys.stdout.write(rendered)

    counts = report.summary_counts
    if args.fail_on == "fail" and counts["FAIL"] > 0:
        return 1
    if args.fail_on == "warn" and (counts["FAIL"] > 0 or counts["WARN"] > 0):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
