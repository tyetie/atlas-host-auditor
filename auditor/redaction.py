"""Built-in redaction helpers to sanitize sensitive fields before output."""

from __future__ import annotations

import ipaddress
import re
from typing import Any, Iterable

REDACTED_IP = "[REDACTED_IP]"
REDACTED_HOST = "[REDACTED_HOST]"
REDACTED_EMAIL = "[REDACTED_EMAIL]"
REDACTED_USER = "[REDACTED_USER]"
REDACTED_SECRET = "[REDACTED_SECRET]"
REDACTED_KEY = "[REDACTED_PRIVATE_KEY]"

SENSITIVE_KEY_PATTERN = re.compile(
    r"(^|[_-])(password|passwd|secret|token|api[_-]?key|private[_-]?key|access[_-]?key|"
    r"authorization|auth[_-]?token|auth[_-]?header|auth[_-]?secret|"
    r"credential|credentials|dsn|cookie|session[_-]?id|client[_-]?secret)($|[_-])",
    re.IGNORECASE,
)

PRIVATE_KEY_BLOCK_PATTERN = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
    re.DOTALL,
)

BEARER_PATTERN = re.compile(
    r"\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{8,}",
    re.IGNORECASE,
)

KEY_VALUE_SECRET_PATTERN = re.compile(
    r"(?i)\b(password|passwd|secret|token|api[_-]?key|access[_-]?key|client[_-]?secret|dsn)"
    r"(\s*[:=]\s*)(?:'[^']*'|\"[^\"]*\"|[^\s,;]+)"
)

EMAIL_PATTERN = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")

HOME_PATH_PATTERN = re.compile(r"(/home/)([A-Za-z0-9._-]+)")

IPV4_PATTERN = re.compile(
    r"\b(?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?\b"
)

IPV6_PATTERN = re.compile(
    r"(?<![A-Za-z0-9:])"
    r"(?:(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}"
    r"|(?:[0-9a-fA-F]{1,4}:){1,7}:"
    r"|::(?:[0-9a-fA-F]{1,4}:){0,6}[0-9a-fA-F]{1,4}"
    r"|(?:[0-9a-fA-F]{1,4}:){1,6}:[0-9a-fA-F]{1,4})"
    r"(?:/\d{1,3})?"
    r"(?![A-Za-z0-9:])"
)

FQDN_PATTERN = re.compile(
    r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+"
    r"(?:internal|local|lan|corp|home|arpa|com|net|org|io|dev|app|cloud|edu|gov|example|test)\b",
    re.IGNORECASE,
)

PRESERVED_HOSTS = {
    "localhost",
    "localhost.localdomain",
    "example.invalid",
}

PRESERVED_IP_LITERALS = {
    "0.0.0.0",  # nosec B104: allowlisted literal for redaction, not a socket bind
    "127.0.0.1",
    "::",
    "::1",
}


def _replace_ipv4(match: re.Match[str]) -> str:
    raw = match.group(0)
    base, sep, prefix = raw.partition("/")
    if base in PRESERVED_IP_LITERALS:
        return raw
    try:
        ipaddress.IPv4Address(base)
    except ValueError:
        return raw
    if sep:
        return f"{REDACTED_IP}/{prefix}"
    return REDACTED_IP


def _replace_ipv6(match: re.Match[str]) -> str:
    raw = match.group(0)
    base, sep, prefix = raw.partition("/")
    if base in PRESERVED_IP_LITERALS:
        return raw
    try:
        ipaddress.IPv6Address(base)
    except ValueError:
        return raw
    if sep:
        return f"{REDACTED_IP}/{prefix}"
    return REDACTED_IP


def _replace_fqdn(match: re.Match[str]) -> str:
    raw = match.group(0)
    if raw.lower() in PRESERVED_HOSTS:
        return raw
    return REDACTED_HOST


def redact_text(text: str, extra_hostnames: Iterable[str] = ()) -> str:
    """Redact secrets, IPs, emails, hostnames, and home usernames from a string."""
    if not text:
        return text

    sanitized = PRIVATE_KEY_BLOCK_PATTERN.sub(REDACTED_KEY, text)
    sanitized = BEARER_PATTERN.sub(lambda m: f"{m.group(1)} {REDACTED_SECRET}", sanitized)
    sanitized = KEY_VALUE_SECRET_PATTERN.sub(
        lambda m: f"{m.group(1)}{m.group(2)}{REDACTED_SECRET}",
        sanitized,
    )
    sanitized = EMAIL_PATTERN.sub(REDACTED_EMAIL, sanitized)
    sanitized = HOME_PATH_PATTERN.sub(rf"\1{REDACTED_USER}", sanitized)

    for hostname in extra_hostnames:
        if hostname and len(hostname) >= 3 and hostname.lower() not in PRESERVED_HOSTS:
            pattern = re.compile(re.escape(hostname), re.IGNORECASE)
            sanitized = pattern.sub(REDACTED_HOST, sanitized)

    sanitized = IPV4_PATTERN.sub(_replace_ipv4, sanitized)
    sanitized = IPV6_PATTERN.sub(_replace_ipv6, sanitized)
    sanitized = FQDN_PATTERN.sub(_replace_fqdn, sanitized)
    return sanitized


def redact_data(value: Any, extra_hostnames: Iterable[str] = ()) -> Any:
    """Recursively redact sensitive keys and string values without mutating inputs."""
    hostnames = tuple(extra_hostnames)

    if isinstance(value, dict):
        result: dict[str, Any] = {}
        for key, item in value.items():
            key_str = str(key)
            if SENSITIVE_KEY_PATTERN.search(key_str):
                result[key_str] = REDACTED_SECRET
            else:
                result[key_str] = redact_data(item, hostnames)
        return result

    if isinstance(value, list):
        return [redact_data(item, hostnames) for item in value]

    if isinstance(value, tuple):
        return [redact_data(item, hostnames) for item in value]

    if isinstance(value, str):
        return redact_text(value, hostnames)

    return value
