"""Shared helper utilities for sanitization, redaction, and validation."""

from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any

# Pre-compiled redaction patterns for sensitive values in untrusted logs
_REDACTION_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    # Private key blocks
    (
        re.compile(
            r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----",
            re.IGNORECASE,
        ),
        "[REDACTED_PRIVATE_KEY]",
    ),
    # Authorization Bearer / Basic headers
    (
        re.compile(r"(Authorization\s*[:=]\s*(?:Bearer|Basic)\s+)[^\s,;\"']+", re.IGNORECASE),
        r"\1[REDACTED_TOKEN]",
    ),
    # JWT tokens (header.payload.signature)
    (
        re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"),
        "[REDACTED_JWT]",
    ),
    # Key-value credentials (password, passwd, pwd, secret, api_key, token, access_key)
    (
        re.compile(
            r"((?:password|passwd|pwd|secret|api_key|apikey|access_token|auth_token|token)\s*[:=]\s*['\"]?)([^\s,;'\"]+)",
            re.IGNORECASE,
        ),
        r"\1[REDACTED]",
    ),
    # Common cloud/API token prefixes (sk-, ghp_, AKIA...)
    (re.compile(r"\b(?:sk-[A-Za-z0-9]{16,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16})\b"), "[REDACTED_KEY]"),
]

_CONTROL_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def redact_sensitive_text(text: str) -> str:
    """Redact common credentials, tokens, and private keys from log text."""
    if not text:
        return ""
    cleaned = _CONTROL_CHARS_RE.sub("", text)
    for pattern, replacement in _REDACTION_PATTERNS:
        cleaned = pattern.sub(replacement, cleaned)
    return cleaned


def sanitize_untrusted_text(text: str, max_chars: int = 8000) -> str:
    """Redact secrets and truncate untrusted log content before LLM prompting."""
    redacted = redact_sensitive_text(text)
    if len(redacted) > max_chars:
        return redacted[:max_chars] + "\n...[truncated for prompt safety]"
    return redacted


def validate_non_empty_text(value: Any, field_name: str = "input", max_length: int = 4000) -> str:
    """Validate that user input is a non-empty string within length limits."""
    if not isinstance(value, str):
        raise ValueError(f"{field_name} must be a string.")
    stripped = _CONTROL_CHARS_RE.sub("", value).strip()
    if not stripped:
        raise ValueError(f"{field_name} cannot be empty.")
    if len(stripped) > max_length:
        raise ValueError(f"{field_name} exceeds maximum length of {max_length} characters.")
    return stripped


def utc_now_iso() -> str:
    """Return current UTC timestamp in ISO-8601 format."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def severity_rank(severity: str) -> int:
    """Map severity string to sortable integer rank (higher = more severe)."""
    order = {"low": 1, "medium": 2, "high": 3, "critical": 4}
    return order.get(str(severity).strip().lower(), 0)
