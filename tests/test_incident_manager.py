"""Unit tests for IncidentManager across all 5 demonstration scenarios."""

import json

from backend.incident_manager import SCENARIO_PRESETS, IncidentManager


def test_generate_incident_reports_for_all_scenarios() -> None:
    manager = IncidentManager()

    for scenario_key in SCENARIO_PRESETS:
        report = manager.generate_report(
            scenario_key=scenario_key,
            use_ai_enrichment=False,
        )
        assert report["incident_id"].startswith("INC-")
        assert report["timestamp"].endswith("Z")
        assert report["title"]
        assert report["problem_description"]
        assert report["affected_system"]
        assert report["severity"] in {"low", "medium", "high", "critical"}
        assert len(report["observed_evidence"]) >= 1
        assert report["possible_root_cause"]
        assert len(report["recommended_troubleshooting_steps"]) >= 3
        assert report["escalation_recommendations"]
        assert report["status"]

        md_output = manager.to_markdown(report)
        assert f"# Incident Report: {report['incident_id']}" in md_output
        assert "## Observed Evidence" in md_output

        json_output = manager.to_json(report)
        parsed = json.loads(json_output)
        assert parsed["incident_id"] == report["incident_id"]
