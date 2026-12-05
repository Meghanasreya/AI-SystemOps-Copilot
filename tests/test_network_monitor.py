"""Unit tests for the NetworkMonitor module."""

from backend.network_monitor import NetworkMonitor


def test_network_overview_summary_and_states() -> None:
    monitor = NetworkMonitor()
    overview = monitor.get_overview()

    assert overview["is_simulated"] is True
    summary = overview["summary"]
    assert summary["total_servers"] == 7
    assert summary["online_servers"] == 6
    assert summary["offline_servers"] == 1
    assert summary["critical_count"] >= 3
    assert summary["healthy_count"] >= 2

    by_id = {s["server_id"]: s for s in overview["servers"]}
    assert by_id["srv-cache-jp-01"]["status"] == "offline"
    assert by_id["srv-cache-jp-01"]["health_state"] == "critical"
    assert by_id["srv-db-jp-01"]["health_state"] == "critical"
    assert by_id["srv-edge-gw-01"]["health_state"] == "critical"
    assert by_id["srv-web-jp-01"]["health_state"] == "healthy"


def test_network_context_summary_contains_observed_evidence() -> None:
    monitor = NetworkMonitor()
    context = monitor.build_context_summary()

    assert "srv-cache-jp-01" in context
    assert "srv-db-jp-01" in context
    assert "srv-edge-gw-01" in context
    assert "SIMULATED INFRASTRUCTURE TELEMETRY" in context
