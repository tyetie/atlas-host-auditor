"""Markdown table and sanitized JSON report renderers for atlas-host-auditor."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from auditor.models import AuditReport
from auditor.redaction import redact_data, redact_text


def _extract_hostnames(host: str) -> list[str]:
    names: list[str] = []
    if host and host.lower() not in {"localhost", "unknown"}:
        names.append(host)
        short = host.split(".", 1)[0]
        if short and len(short) >= 4 and short != host:
            names.append(short)
    return names


def sanitize_report_dict(report: AuditReport, *, redact: bool = True) -> dict[str, Any]:
    """Convert an AuditReport to a dictionary, optionally applying built-in redaction."""
    raw = report.to_dict()
    if not redact:
        raw["redaction_applied"] = False
        return raw

    extra_hosts = _extract_hostnames(report.host)
    sanitized = redact_data(raw, extra_hostnames=extra_hosts)
    sanitized["redaction_applied"] = True
    return sanitized


def _escape_md_cell(value: Any) -> str:
    text = str(value).replace("\r", " ").replace("\n", " ").strip()
    return text.replace("|", "\\|")


def render_json(report: AuditReport, *, redact: bool = True, indent: int = 2) -> str:
    """Render an AuditReport as formatted, sanitized JSON."""
    payload = sanitize_report_dict(report, redact=redact)
    return json.dumps(payload, indent=indent, sort_keys=False) + "\n"


def render_markdown(report: AuditReport, *, redact: bool = True) -> str:
    """Render an AuditReport as a Markdown summary table with remediation notes."""
    data = sanitize_report_dict(report, redact=redact)
    summary = data["summary"]
    results = data["results"]

    lines = [
        "# atlas-host-auditor Posture Report",
        "",
        f"- **Host:** `{_escape_md_cell(data['host'])}`",
        f"- **Generated (UTC):** `{_escape_md_cell(data['generated_at'])}`",
        f"- **Mode:** `{_escape_md_cell(data['mode'])}`",
        f"- **Redaction:** `{'enabled' if data['redaction_applied'] else 'disabled'}`",
        (
            f"- **Summary:** {summary['PASS']} PASS | {summary['WARN']} WARN | "
            f"{summary['FAIL']} FAIL | {summary['SKIP']} SKIP (Total: {summary['TOTAL']})"
        ),
        "",
        "| ID | Category | Severity | Status | Check | Summary |",
        "| --- | --- | --- | --- | --- | --- |",
    ]

    for item in results:
        lines.append(
            "| "
            + " | ".join(
                [
                    _escape_md_cell(item["check_id"]),
                    _escape_md_cell(item["category"]),
                    _escape_md_cell(item["severity"]),
                    _escape_md_cell(item["status"]),
                    _escape_md_cell(item["title"]),
                    _escape_md_cell(item["summary"]),
                ]
            )
            + " |"
        )

    findings = [item for item in results if item["status"] in {"FAIL", "WARN"}]
    if findings:
        lines.extend(["", "## Remediation Notes", ""])
        for item in findings:
            remediation = item.get("remediation") or "Review host configuration and apply least-privilege defaults."
            if redact:
                remediation = redact_text(remediation, extra_hostnames=_extract_hostnames(report.host))
            lines.append(
                f"- **{item['check_id']} ({item['status']} / {item['severity']}):** "
                f"{item['title']} — {remediation}"
            )

    return "\n".join(lines) + "\n"


def write_output(content: str, output_path: Path) -> None:
    """Write rendered report content to disk, creating parent directories if needed."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(content, encoding="utf-8")
