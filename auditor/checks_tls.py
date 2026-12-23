"""Read-only TLS certificate expiry and protocol/cipher posture checks."""

from __future__ import annotations

import socket
import ssl
from datetime import datetime, timezone
from typing import Any

from auditor.models import CheckResult

ALLOWED_PROTOCOLS = {"TLSv1.3", "TLSv1.2"}
LEGACY_PROTOCOLS = {"SSLv2", "SSLv3", "TLSv1", "TLSv1.0", "TLSv1.1"}

WEAK_CIPHER_TOKENS = ("RC4", "DES", "3DES", "MD5", "NULL", "EXPORT", "ANON", "ADH", "AECDH")
STRONG_AEAD_TOKENS = ("GCM", "CHACHA20", "POLY1305", "CCM")


def _parse_iso_or_cert_time(raw: str | None) -> datetime | None:
    if not raw:
        return None
    text = raw.strip()
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.astimezone(timezone.utc)
    except ValueError:
        pass
    try:
        return datetime.strptime(text, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def probe_tls_endpoint(target: str, timeout: int = 5) -> dict[str, Any]:
    """Perform a read-only TLS handshake to collect cert expiry, protocol, and cipher."""
    host, sep, port_str = target.rpartition(":")
    if sep and port_str.isdigit():
        hostname = host.strip("[]")
        port = int(port_str)
    else:
        hostname = target.strip("[]")
        port = 443

    context = ssl.create_default_context()
    try:
        with socket.create_connection((hostname, port), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert() or {}
                protocol = ssock.version() or "unknown"
                cipher_info = ssock.cipher()
                cipher_name = cipher_info[0] if cipher_info else "unknown"
                not_after = cert.get("notAfter")
                parsed_expiry = _parse_iso_or_cert_time(not_after)
                return {
                    "target": f"{hostname}:{port}",
                    "not_after": parsed_expiry.isoformat() if parsed_expiry else not_after,
                    "protocol": protocol,
                    "cipher": cipher_name,
                    "hostname_verified": True,
                }
    except Exception as exc:  # noqa: BLE001
        return {
            "target": f"{hostname}:{port}",
            "error": str(exc),
        }


def collect_tls_snapshot(targets: list[str] | None = None) -> dict[str, Any]:
    """Collect TLS endpoint posture for caller-supplied targets."""
    if not targets:
        return {"_unavailable": "No TLS targets specified (use --target host:port)"}
    endpoints = [probe_tls_endpoint(target) for target in targets]
    return {"endpoints": endpoints}


def _evaluate_cipher(cipher: str) -> tuple[str, str]:
    upper = cipher.upper()
    if not cipher or upper == "UNKNOWN":
        return "WARN", "unknown"
    if any(token in upper for token in WEAK_CIPHER_TOKENS):
        return "FAIL", "weak"
    if any(token in upper for token in STRONG_AEAD_TOKENS) or upper.startswith("TLS_"):
        return "PASS", "strong-aead"
    if "CBC" in upper:
        return "WARN", "legacy-cbc"
    return "WARN", "unclassified"


def evaluate_tls_posture(
    tls_data: dict[str, Any] | list[dict[str, Any]] | None,
    *,
    warn_days: int = 30,
    fail_days: int = 7,
    reference_time: datetime | None = None,
) -> list[CheckResult]:
    """Evaluate TLS certificate expiry thresholds, protocol version, and cipher strength."""
    if isinstance(tls_data, list):
        endpoints = tls_data
    elif isinstance(tls_data, dict):
        if tls_data.get("_unavailable"):
            return [
                CheckResult(
                    check_id="TLS-000",
                    category="tls",
                    title="TLS endpoint availability",
                    status="SKIP",
                    severity="INFO",
                    summary=f"TLS checks skipped: {tls_data['_unavailable']}.",
                    remediation="Pass --target host:port for live TLS checks or use --demo mode.",
                )
            ]
        endpoints = tls_data.get("endpoints", []) or []
    else:
        return [
            CheckResult(
                check_id="TLS-000",
                category="tls",
                title="TLS endpoint availability",
                status="SKIP",
                severity="INFO",
                summary="TLS checks skipped: no endpoint snapshot provided.",
            )
        ]

    if not endpoints:
        return [
            CheckResult(
                check_id="TLS-000",
                category="tls",
                title="TLS endpoints configured",
                status="SKIP",
                severity="INFO",
                summary="No TLS endpoints configured for evaluation.",
            )
        ]

    now = (reference_time or datetime.now(timezone.utc)).astimezone(timezone.utc)
    results: list[CheckResult] = []

    for idx, ep in enumerate(endpoints, start=1):
        target = str(ep.get("target", f"endpoint-{idx}"))
        if ep.get("error"):
            results.append(
                CheckResult(
                    check_id=f"TLS-ERR-{idx:02d}",
                    category="tls",
                    title=f"TLS probe reachable ({target})",
                    status="FAIL",
                    severity="HIGH",
                    summary=f"TLS handshake failed for {target}: {ep['error']}.",
                    evidence={"target": target, "error": str(ep["error"])},
                    remediation="Verify endpoint reachability, DNS resolution, and certificate chain.",
                )
            )
            continue

        # 1. Certificate expiry threshold
        days_remaining: int | None = None
        if ep.get("days_remaining") is not None:
            days_remaining = int(ep["days_remaining"])
        else:
            expiry = _parse_iso_or_cert_time(ep.get("not_after"))
            if expiry is not None:
                days_remaining = int((expiry - now).total_seconds() // 86400)

        if days_remaining is None:
            results.append(
                CheckResult(
                    check_id=f"TLS-001-{idx:02d}",
                    category="tls",
                    title=f"Certificate expiry ({target})",
                    status="WARN",
                    severity="MEDIUM",
                    summary=f"Certificate expiry could not be determined for {target}.",
                    evidence={"target": target},
                    remediation="Ensure certificate metadata exposes a valid not_after timestamp.",
                )
            )
        elif days_remaining < fail_days:
            status_desc = "expired" if days_remaining < 0 else f"expires in {days_remaining}d (< {fail_days}d)"
            results.append(
                CheckResult(
                    check_id=f"TLS-001-{idx:02d}",
                    category="tls",
                    title=f"Certificate expiry ({target})",
                    status="FAIL",
                    severity="CRITICAL",
                    summary=f"Certificate for {target} {status_desc}.",
                    evidence={"target": target, "days_remaining": days_remaining, "fail_days": fail_days},
                    remediation="Renew and reload the TLS certificate immediately.",
                )
            )
        elif days_remaining < warn_days:
            results.append(
                CheckResult(
                    check_id=f"TLS-001-{idx:02d}",
                    category="tls",
                    title=f"Certificate expiry ({target})",
                    status="WARN",
                    severity="MEDIUM",
                    summary=f"Certificate for {target} expires in {days_remaining}d (< {warn_days}d warning threshold).",
                    evidence={"target": target, "days_remaining": days_remaining, "warn_days": warn_days},
                    remediation="Verify automated certificate renewal timer and renew before expiry.",
                )
            )
        else:
            results.append(
                CheckResult(
                    check_id=f"TLS-001-{idx:02d}",
                    category="tls",
                    title=f"Certificate expiry ({target})",
                    status="PASS",
                    severity="MEDIUM",
                    summary=f"Certificate for {target} valid for {days_remaining}d.",
                    evidence={"target": target, "days_remaining": days_remaining},
                )
            )

        # 2. TLS protocol version
        protocol = str(ep.get("protocol", "unknown")).strip()
        if protocol in ALLOWED_PROTOCOLS:
            results.append(
                CheckResult(
                    check_id=f"TLS-002-{idx:02d}",
                    category="tls",
                    title=f"TLS protocol ({target})",
                    status="PASS",
                    severity="HIGH",
                    summary=f"{target} negotiated modern protocol {protocol}.",
                    evidence={"target": target, "protocol": protocol},
                )
            )
        elif protocol in LEGACY_PROTOCOLS:
            results.append(
                CheckResult(
                    check_id=f"TLS-002-{idx:02d}",
                    category="tls",
                    title=f"TLS protocol ({target})",
                    status="FAIL",
                    severity="HIGH",
                    summary=f"{target} negotiated deprecated protocol {protocol}.",
                    evidence={"target": target, "protocol": protocol},
                    remediation="Disable SSLv3/TLS 1.0/TLS 1.1 and enforce TLS 1.2+ (prefer TLS 1.3).",
                )
            )
        else:
            results.append(
                CheckResult(
                    check_id=f"TLS-002-{idx:02d}",
                    category="tls",
                    title=f"TLS protocol ({target})",
                    status="WARN",
                    severity="MEDIUM",
                    summary=f"{target} reported unknown TLS protocol: {protocol}.",
                    evidence={"target": target, "protocol": protocol},
                    remediation="Verify server TLS protocol configuration explicitly.",
                )
            )

        # 3. Cipher suite strength
        cipher = str(ep.get("cipher", "unknown")).strip()
        cipher_status, cipher_class = _evaluate_cipher(cipher)
        if cipher_status == "PASS":
            results.append(
                CheckResult(
                    check_id=f"TLS-003-{idx:02d}",
                    category="tls",
                    title=f"TLS cipher strength ({target})",
                    status="PASS",
                    severity="HIGH",
                    summary=f"{target} negotiated strong cipher {cipher}.",
                    evidence={"target": target, "cipher": cipher, "classification": cipher_class},
                )
            )
        elif cipher_status == "FAIL":
            results.append(
                CheckResult(
                    check_id=f"TLS-003-{idx:02d}",
                    category="tls",
                    title=f"TLS cipher strength ({target})",
                    status="FAIL",
                    severity="HIGH",
                    summary=f"{target} negotiated weak cipher {cipher}.",
                    evidence={"target": target, "cipher": cipher, "classification": cipher_class},
                    remediation="Restrict server cipher suites to AEAD ciphers (GCM / ChaCha20-Poly1305).",
                )
            )
        else:
            results.append(
                CheckResult(
                    check_id=f"TLS-003-{idx:02d}",
                    category="tls",
                    title=f"TLS cipher strength ({target})",
                    status="WARN",
                    severity="MEDIUM",
                    summary=f"{target} negotiated non-AEAD or unclassified cipher {cipher}.",
                    evidence={"target": target, "cipher": cipher, "classification": cipher_class},
                    remediation="Prefer modern TLS 1.3 or ECDHE-*-GCM/CHACHA20-POLY1305 cipher suites.",
                )
            )

    return results


def run_checks(
    snapshot: dict[str, Any] | None = None,
    *,
    targets: list[str] | None = None,
    warn_days: int = 30,
    fail_days: int = 7,
    reference_time: datetime | None = None,
) -> list[CheckResult]:
    """Run TLS checks from a snapshot or live endpoint probes."""
    if snapshot is not None:
        ref = reference_time or _parse_iso_or_cert_time(snapshot.get("reference_time") or snapshot.get("generated_at"))
        return evaluate_tls_posture(
            snapshot.get("tls"),
            warn_days=warn_days,
            fail_days=fail_days,
            reference_time=ref,
        )
    return evaluate_tls_posture(
        collect_tls_snapshot(targets),
        warn_days=warn_days,
        fail_days=fail_days,
        reference_time=reference_time,
    )
