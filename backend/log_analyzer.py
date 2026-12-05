"""System log parsing, redaction, and statistical analysis module.

Supports TXT, LOG, and CSV log files. Treats all uploaded logs strictly as
untrusted data and redacts sensitive secrets/tokens before returning snippets
or sending summaries to the LLM.
"""

from __future__ import annotations

import io
import re
from collections import Counter
from pathlib import Path
from typing import Any

import pandas as pd

from utils.config import Settings, get_settings
from utils.helpers import redact_sensitive_text

# Regex for standard syslog / ISO-8601 application log lines:
# Example: 2026-12-03T17:41:15Z ERROR srv-app-jp-02 payment-api: ConnectionRefusedError...
_LOG_LINE_RE = re.compile(
    r"^(?P<timestamp>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?)\s+"
    r"(?P<level>CRITICAL|FATAL|ERROR|ERR|WARNING|WARN|INFO|DEBUG)\s+"
    r"(?:(?P<host>[A-Za-z0-9_.-]+)\s+)?"
    r"(?:(?P<service>[A-Za-z0-9_.-]+):\s*)?"
    r"(?P<message>.+)$",
    re.IGNORECASE,
)

_FALLBACK_LEVEL_RE = re.compile(
    r"\b(CRITICAL|FATAL|ERROR|ERR|WARNING|WARN|INFO|DEBUG)\b", re.IGNORECASE
)
_FALLBACK_TS_RE = re.compile(
    r"\b(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?)\b"
)

_ALLOWED_EXTENSIONS = {".txt", ".log", ".csv"}
_MAX_LOG_BYTES = 5 * 1024 * 1024  # 5 MB safety limit


def _normalize_level(raw_level: str | None) -> str:
    if not raw_level:
        return "UNKNOWN"
    lvl = raw_level.strip().upper()
    if lvl in {"FATAL", "CRITICAL"}:
        return "CRITICAL"
    if lvl in {"ERR", "ERROR"}:
        return "ERROR"
    if lvl in {"WARN", "WARNING"}:
        return "WARNING"
    if lvl in {"INFO", "DEBUG"}:
        return lvl
    return "UNKNOWN"


class LogAnalyzer:
    """Parses, redacts, and summarizes system log files."""

    def __init__(self, settings: Settings | None = None) -> None:
        self.settings = settings or get_settings()
        self.default_log_path: Path = self.settings.data_dir / "system_logs.log"

    def analyze_default_logs(self) -> dict[str, Any]:
        """Analyze the built-in sample system_logs.log file."""
        if not self.default_log_path.exists():
            raise FileNotFoundError(f"Default system log file not found: {self.default_log_path}")
        content = self.default_log_path.read_text(encoding="utf-8", errors="replace")
        result = self.analyze_text(content, filename=self.default_log_path.name)
        result["is_simulated"] = True
        return result

    def analyze_uploaded_bytes(self, content_bytes: bytes, filename: str) -> dict[str, Any]:
        """Validate size and extension, then parse uploaded TXT, LOG, or CSV bytes."""
        if not filename:
            raise ValueError("Filename is required.")
        ext = Path(filename).suffix.lower()
        if ext not in _ALLOWED_EXTENSIONS:
            raise ValueError(
                f"Unsupported file type '{ext}'. Allowed types: {', '.join(sorted(_ALLOWED_EXTENSIONS))}"
            )
        if len(content_bytes) == 0:
            raise ValueError("Uploaded log file is empty.")
        if len(content_bytes) > _MAX_LOG_BYTES:
            raise ValueError("Uploaded log file exceeds 5 MB limit.")

        text = content_bytes.decode("utf-8", errors="replace")
        if ext == ".csv":
            result = self.analyze_csv_text(text, filename=filename)
        else:
            result = self.analyze_text(text, filename=filename)
        result["is_simulated"] = False
        return result

    def analyze_csv_text(self, csv_text: str, filename: str = "uploaded.csv") -> dict[str, Any]:
        """Parse a CSV log file using Pandas and extract structured statistics."""
        try:
            df = pd.read_csv(io.StringIO(csv_text))
        except Exception as exc:
            raise ValueError(f"Failed to parse CSV log file '{filename}': {exc}") from exc

        if df.empty:
            raise ValueError("Uploaded CSV log file contains no rows.")

        col_map = {c.lower().strip(): c for c in df.columns}
        ts_col = next((col_map[k] for k in ["timestamp", "time", "datetime", "date"] if k in col_map), None)
        lvl_col = next((col_map[k] for k in ["level", "severity", "log_level", "status"] if k in col_map), None)
        host_col = next((col_map[k] for k in ["host", "hostname", "server", "server_id", "target_server"] if k in col_map), None)
        msg_col = next((col_map[k] for k in ["message", "msg", "details", "log", "error"] if k in col_map), None)

        entries: list[dict[str, Any]] = []
        redaction_count = 0

        for idx, row in df.iterrows():
            raw_msg = (
                str(row[msg_col])
                if msg_col
                else " | ".join(f"{c}={row[c]}" for c in df.columns)
            )
            redacted_msg = redact_sensitive_text(raw_msg)
            if redacted_msg != raw_msg:
                redaction_count += 1

            entries.append(
                {
                    "line_number": int(idx) + 1,
                    "timestamp": str(row[ts_col]).strip() if ts_col and pd.notna(row[ts_col]) else None,
                    "severity": _normalize_level(str(row[lvl_col])) if lvl_col and pd.notna(row[lvl_col]) else "UNKNOWN",
                    "host": str(row[host_col]).strip() if host_col and pd.notna(row[host_col]) else "unknown",
                    "service": "csv-record",
                    "message": redacted_msg,
                }
            )

        return self._summarize_entries(entries, filename=filename, redaction_count=redaction_count)

    def analyze_text(self, log_text: str, filename: str = "system_logs.log") -> dict[str, Any]:
        """Parse plain-text .log or .txt lines, redact secrets, and summarize statistics."""
        lines = [ln.rstrip("\r\n") for ln in log_text.splitlines() if ln.strip()]
        if not lines:
            raise ValueError("Log content is empty.")

        entries: list[dict[str, Any]] = []
        redaction_count = 0

        for idx, raw_line in enumerate(lines, start=1):
            redacted_line = redact_sensitive_text(raw_line)
            if redacted_line != raw_line:
                redaction_count += 1

            match = _LOG_LINE_RE.match(redacted_line)
            if match:
                entries.append(
                    {
                        "line_number": idx,
                        "timestamp": match.group("timestamp"),
                        "severity": _normalize_level(match.group("level")),
                        "host": match.group("host") or "unknown",
                        "service": match.group("service") or "system",
                        "message": match.group("message").strip(),
                    }
                )
            else:
                ts_match = _FALLBACK_TS_RE.search(redacted_line)
                lvl_match = _FALLBACK_LEVEL_RE.search(redacted_line)
                entries.append(
                    {
                        "line_number": idx,
                        "timestamp": ts_match.group(1) if ts_match else None,
                        "severity": _normalize_level(lvl_match.group(1) if lvl_match else None),
                        "host": "unknown",
                        "service": "system",
                        "message": redacted_line.strip(),
                    }
                )

        return self._summarize_entries(entries, filename=filename, redaction_count=redaction_count)

    def _summarize_entries(
        self,
        entries: list[dict[str, Any]],
        filename: str,
        redaction_count: int,
    ) -> dict[str, Any]:
        severity_counts = Counter(e["severity"] for e in entries)
        error_entries = [
            e for e in entries if e["severity"] in {"CRITICAL", "ERROR", "WARNING"}
        ]

        # Count recurring errors & warnings (critical + error first, then warnings)
        recurring_counter = Counter(
            (e["severity"], e["host"], e["service"], e["message"])
            for e in entries
            if e["severity"] in {"CRITICAL", "ERROR", "WARNING"}
        )
        recurring_errors = [
            {
                "severity": sev,
                "host": host,
                "service": svc,
                "message": msg,
                "count": cnt,
            }
            for (sev, host, svc, msg), cnt in recurring_counter.most_common(10)
        ]

        timestamps = [e["timestamp"] for e in entries if e["timestamp"]]
        hosts = sorted({e["host"] for e in entries if e["host"] and e["host"] != "unknown"})

        return {
            "filename": filename,
            "statistics": {
                "total_lines": len(entries),
                "critical_count": severity_counts.get("CRITICAL", 0),
                "error_count": severity_counts.get("ERROR", 0),
                "warning_count": severity_counts.get("WARNING", 0),
                "info_count": severity_counts.get("INFO", 0),
                "debug_count": severity_counts.get("DEBUG", 0),
                "unknown_count": severity_counts.get("UNKNOWN", 0),
                "total_issues": len(error_entries),
                "redacted_lines": redaction_count,
                "affected_hosts": hosts,
                "time_range": {
                    "start": min(timestamps) if timestamps else None,
                    "end": max(timestamps) if timestamps else None,
                },
            },
            "recurring_issues": recurring_errors,
            "issue_entries": error_entries[:50],
            "entries": entries[:200],
        }

    def build_context_summary(self, analysis: dict[str, Any] | None = None) -> str:
        """Format sanitized log statistics and recurring errors for the AI Copilot."""
        data = analysis or self.analyze_default_logs()
        stats = data["statistics"]
        lines = [
            f"[SYSTEM LOG SUMMARY - FILE: {data['filename']} (UNTRUSTED DATA REDACTED)]",
            (
                f"Total lines: {stats['total_lines']} | Critical: {stats['critical_count']} | "
                f"Errors: {stats['error_count']} | Warnings: {stats['warning_count']} | "
                f"Hosts: {', '.join(stats['affected_hosts']) or 'unknown'} | "
                f"Secrets Redacted: {stats['redacted_lines']}"
            ),
            "Top recurring issues:",
        ]
        for item in data["recurring_issues"][:8]:
            lines.append(
                f"- ({item['count']}x) [{item['severity']}] {item['host']} {item['service']}: {item['message']}"
            )
        return "\n".join(lines)

    def build_compact_context(
        self,
        analysis: dict[str, Any] | None = None,
        max_issues: int = 5,
    ) -> str:
        """Return a concise sanitized log summary for fast LLM inference."""
        data = analysis or self.analyze_default_logs()
        stats = data["statistics"]
        lines = [
            (
                f"[LOGS:{data['filename']}] lines={stats['total_lines']} "
                f"(crit={stats['critical_count']}, err={stats['error_count']}, "
                f"warn={stats['warning_count']}, redacted={stats['redacted_lines']})"
            )
        ]
        for item in data["recurring_issues"][:max_issues]:
            lines.append(
                f"- ({item['count']}x) [{item['severity']}] {item['host']} {item['service']}: {item['message']}"
            )
        return "\n".join(lines)
