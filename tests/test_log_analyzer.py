"""Unit tests for System LogAnalyzer parsing and secret redaction."""

import pytest

from backend.log_analyzer import LogAnalyzer


def test_default_system_logs_parsing_and_redaction() -> None:
    analyzer = LogAnalyzer()
    result = analyzer.analyze_default_logs()
    stats = result["statistics"]

    assert stats["total_lines"] == 18
    assert stats["critical_count"] >= 2
    assert stats["error_count"] >= 6
    assert stats["warning_count"] >= 4
    assert stats["redacted_lines"] >= 1

    # Verify synthetic secret token was redacted
    joined_messages = "\n".join(e["message"] for e in result["entries"])
    assert "sk-demoTestSecret1234567890abcd" not in joined_messages
    assert "token=[REDACTED]" in joined_messages

    # Verify recurring ConnectionRefusedError is counted
    top_messages = {item["message"]: item["count"] for item in result["recurring_issues"]}
    assert any("ConnectionRefusedError" in msg and cnt == 4 for msg, cnt in top_messages.items())


def test_uploaded_csv_log_analysis_and_redaction() -> None:
    analyzer = LogAnalyzer()
    csv_bytes = (
        "timestamp,level,host,message\n"
        "2026-12-03T10:00:00Z,ERROR,app-01,Authorization: Bearer superSecretToken12345 failed\n"
        "2026-12-03T10:01:00Z,WARNING,app-01,High response time\n"
    ).encode("utf-8")

    res = analyzer.analyze_uploaded_bytes(csv_bytes, filename="sample.csv")
    assert res["statistics"]["total_lines"] == 2
    assert res["statistics"]["error_count"] == 1
    assert res["statistics"]["warning_count"] == 1
    assert res["statistics"]["redacted_lines"] == 1
    assert "superSecretToken12345" not in res["entries"][0]["message"]


def test_uploaded_log_validation_errors() -> None:
    analyzer = LogAnalyzer()
    with pytest.raises(ValueError, match="Unsupported file type"):
        analyzer.analyze_uploaded_bytes(b"abc", filename="malware.exe")

    with pytest.raises(ValueError, match="empty"):
        analyzer.analyze_uploaded_bytes(b"", filename="empty.log")
