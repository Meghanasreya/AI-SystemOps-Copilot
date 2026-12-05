"""Unit tests for deterministic SecurityAnalyzer rules."""

import pandas as pd
import pytest

from backend.security_analyzer import SecurityAnalyzer


def test_default_security_logs_detect_bruteforce_and_anomalies() -> None:
    analyzer = SecurityAnalyzer()
    result = analyzer.analyze_default_logs()

    assert result["is_simulated"] is True
    summary = result["summary"]
    assert summary["total_events"] >= 20
    assert summary["severity_counts"]["critical"] >= 2
    assert summary["severity_counts"]["high"] >= 2

    rules = {a["rule_name"] for a in result["alerts"]}
    assert "Brute-Force / Repeated Failed Logins" in rules
    assert "Unusual Off-Hours External Login" in rules
    assert "Unauthorized Privilege Escalation Attempt" in rules


def test_security_rules_classify_medium_and_low_severities() -> None:
    analyzer = SecurityAnalyzer()
    df = pd.DataFrame(
        [
            {
                "timestamp": "2026-12-03T12:00:00Z",
                "source_ip": "10.0.0.50",
                "target_server": "srv-web-jp-01",
                "username": "alice",
                "event_type": "ssh_login",
                "status": "failed",
            },
            {
                "timestamp": "2026-12-03T12:01:00Z",
                "source_ip": "10.0.0.50",
                "target_server": "srv-web-jp-01",
                "username": "alice",
                "event_type": "ssh_login",
                "status": "failed",
            },
            {
                "timestamp": "2026-12-03T12:02:00Z",
                "source_ip": "10.0.0.50",
                "target_server": "srv-web-jp-01",
                "username": "alice",
                "event_type": "ssh_login",
                "status": "failed",
            },
            {
                "timestamp": "2026-12-03T13:00:00Z",
                "source_ip": "10.0.0.99",
                "target_server": "srv-mon-jp-01",
                "username": "bob",
                "event_type": "web_sso",
                "status": "failed",
            },
        ]
    )

    result = analyzer.analyze_dataframe(df)
    severities = {a["severity"] for a in result["alerts"]}
    assert "medium" in severities
    assert "low" in severities


def test_security_analyzer_rejects_missing_columns() -> None:
    analyzer = SecurityAnalyzer()
    bad_df = pd.DataFrame([{"timestamp": "2026-12-03T12:00:00Z"}])
    with pytest.raises(ValueError, match="missing required columns"):
        analyzer.analyze_dataframe(bad_df)
