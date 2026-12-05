"""Structured Incident Report generator combining deterministic evidence and AI analysis."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any

from backend.chatbot import SystemOpsChatbot
from backend.log_analyzer import LogAnalyzer
from backend.network_monitor import NetworkMonitor
from backend.security_analyzer import SecurityAnalyzer
from utils.config import Settings, get_settings
from utils.helpers import utc_now_iso

SCENARIO_PRESETS: dict[str, dict[str, Any]] = {
    "network_slowdown": {
        "label": "Scenario 1: Network Slowdown (High Latency & Packet Loss)",
        "title": "WAN Uplink Degradation Causing High Latency and Packet Loss",
        "affected_system": "srv-edge-gw-01, srv-app-jp-02 (Tokyo-DC1)",
        "severity": "high",
        "status": "Investigating",
        "focus_query": "Why is my network slow on srv-edge-gw-01 and srv-app-jp-02 with high latency and packet loss?",
    },
    "server_outage": {
        "label": "Scenario 2: Server Outage (Redis Cache Node Unreachable)",
        "title": "Redis Cache Node Outage Triggering Cascading API Connection Failures",
        "affected_system": "srv-cache-jp-01 (Osaka-DC2), srv-app-jp-02, srv-web-jp-01",
        "severity": "critical",
        "status": "Open",
        "focus_query": "Which server is offline and what caused srv-cache-jp-01 outage and 502 errors?",
    },
    "brute_force_attack": {
        "label": "Scenario 3: Brute-Force Login & Security Anomalies",
        "title": "SSH Brute-Force Campaign & Off-Hours External Login Detected",
        "affected_system": "srv-auth-jp-01, srv-db-jp-01, srv-app-jp-02",
        "severity": "critical",
        "status": "Open",
        "focus_query": "Explain the brute-force failed login attempts and unusual off-hours login alerts.",
    },
    "high_cpu_memory": {
        "label": "Scenario 4: High CPU & Memory Utilization on Primary Database",
        "title": "Critical CPU & Memory Exhaustion on Primary PostgreSQL Server",
        "affected_system": "srv-db-jp-01 (postgres-primary-01.tokyo.local)",
        "severity": "critical",
        "status": "Investigating",
        "focus_query": "Which server has high CPU and memory utilization and what is impacting PostgreSQL?",
    },
    "application_log_failure": {
        "label": "Scenario 5: Application Failure Identified in System Logs",
        "title": "Payment API ConnectionRefusedError & Reverse Proxy 502/504 Cascade",
        "affected_system": "srv-app-jp-02, srv-web-jp-01, srv-cache-jp-01",
        "severity": "high",
        "status": "Open",
        "focus_query": "Explain the recurring ConnectionRefusedError, OOM kill, and 502/504 errors in system_logs.log.",
    },
}


class IncidentManager:
    """Builds, formats, and exports structured incident reports (Markdown & JSON)."""

    def __init__(
        self,
        settings: Settings | None = None,
        network_monitor: NetworkMonitor | None = None,
        security_analyzer: SecurityAnalyzer | None = None,
        log_analyzer: LogAnalyzer | None = None,
        chatbot: SystemOpsChatbot | None = None,
    ) -> None:
        self.settings = settings or get_settings()
        self.network_monitor = network_monitor or NetworkMonitor(self.settings)
        self.security_analyzer = security_analyzer or SecurityAnalyzer(self.settings)
        self.log_analyzer = log_analyzer or LogAnalyzer(self.settings)
        self.chatbot = chatbot or SystemOpsChatbot(
            settings=self.settings,
            network_monitor=self.network_monitor,
            security_analyzer=self.security_analyzer,
            log_analyzer=self.log_analyzer,
        )

    def _collect_observed_evidence(self, scenario_key: str | None = None) -> tuple[list[str], list[str]]:
        """Gather deterministic observed facts from telemetry, security, and logs."""
        evidence: list[str] = []
        sources: list[str] = ["data/servers.json", "data/network_metrics.csv", "data/security_logs.csv", "data/system_logs.log"]

        net = self.network_monitor.get_overview()
        for finding in net["findings"]:
            sid = finding["server_id"]
            if scenario_key == "network_slowdown" and sid not in {"srv-edge-gw-01", "srv-app-jp-02"}:
                continue
            if scenario_key == "server_outage" and sid not in {"srv-cache-jp-01", "srv-app-jp-02"}:
                continue
            if scenario_key == "high_cpu_memory" and sid != "srv-db-jp-01":
                continue
            for issue in finding["issues"]:
                evidence.append(f"[Telemetry] {sid} ({finding['hostname']}): {issue}")

        sec = self.security_analyzer.analyze_default_logs()
        if scenario_key in {None, "brute_force_attack"}:
            for alert in sec["alerts"][:5]:
                evidence.append(f"[Security/{alert['severity'].upper()}] {alert['evidence']}")

        logs = self.log_analyzer.analyze_default_logs()
        if scenario_key in {None, "server_outage", "application_log_failure", "high_cpu_memory", "network_slowdown"}:
            for item in logs["recurring_issues"][:5]:
                evidence.append(
                    f"[SystemLog/{item['severity']}] ({item['count']}x) {item['host']} {item['service']}: {item['message']}"
                )

        if not evidence:
            evidence.append("No critical anomalies matched the selected filter; see full telemetry snapshot.")
        return evidence, sources

    def _deterministic_analysis(self, scenario_key: str) -> tuple[str, str, list[str], str]:
        """Return deterministic (description, root_cause, steps, escalation) baseline."""
        if scenario_key == "network_slowdown":
            return (
                "Edge gateway srv-edge-gw-01 and downstream Payment API srv-app-jp-02 show severe RTT spikes (245.6 ms and 188.2 ms) and packet loss (6.8% and 4.2%).",
                "Suspected WAN/inter-DC uplink congestion, faulty transceiver, or BGP path degradation on Tokyo-Osaka link (hypothesis requiring mtr/interface counter verification).",
                [
                    "Run `mtr -rw 10.10.1.1` and `mtr -rw 10.20.4.15` to isolate the hop introducing latency and packet loss.",
                    "Inspect `ip -s link show` on srv-edge-gw-01 for RX/TX drops or CRC errors.",
                    "Review BGP peering status and bandwidth saturation graphs between Tokyo-DC1 and Osaka-DC2.",
                    "Temporarily route non-critical replication traffic off the congested uplink.",
                ],
                "Escalate to Network Engineering (SEV-2) if packet loss remains > 2% for more than 10 minutes.",
            )
        if scenario_key == "server_outage":
            return (
                "Distributed cache node srv-cache-jp-01 (10.20.4.15) is offline/unreachable (100% packet loss, missed heartbeats for 18 minutes), causing ConnectionRefusedError in payment-api and 502/504 responses at nginx.",
                "System logs show redis-server reached 96.4% memory usage before Linux OOM Killer terminated PID 4812 (status=9/KILL), followed by total node unreachability (requires console check to confirm host vs daemon state).",
                [
                    "Check hypervisor/out-of-band console for srv-cache-jp-01 to verify OS health vs host failure.",
                    "Inspect `dmesg -T | grep -i oom` and `journalctl -u redis` after access is restored.",
                    "Configure Redis `maxmemory-policy` (e.g., `allkeys-lru`) and verify memory limits before restarting service.",
                    "Verify payment-api reconnects cleanly and nginx upstream pool recovers from 502/504 errors.",
                ],
                "Immediate SEV-1 escalation to On-Call SRE / Platform Team.",
            )
        if scenario_key == "brute_force_attack":
            return (
                "Deterministic security rules detected 12 failed SSH attempts from 203.0.113.45 against srv-auth-jp-01, 6 invalid API token attempts from 192.0.2.88, an off-hours password login from 198.51.100.77 on srv-db-jp-01, and an unauthorized sudo attempt on srv-auth-jp-01.",
                "Active external credential-stuffing/brute-force probing combined with potential credential compromise of service account `svc-backup` (hypothesis requiring SOC verification).",
                [
                    "Block external offending IPs (203.0.113.45, 192.0.2.88, 198.51.100.77) at the perimeter firewall/security group.",
                    "Verify with operations whether `svc-backup` login at 03:14 UTC was authorized; if not, rotate credentials and revoke sessions immediately.",
                    "Confirm SSH PasswordAuthentication is disabled and enforce key + MFA authentication.",
                    "Audit `/etc/sudoers` and review API token issuance for `api_admin` on srv-app-jp-02.",
                ],
                "Immediate SEV-1 escalation to Security Operations Center (SOC).",
            )
        if scenario_key == "high_cpu_memory":
            return (
                "Primary PostgreSQL database srv-db-jp-01 is running at 94.6% CPU and 91.8% memory utilization, with active connections reaching 92/100 and fatal connection slot exhaustion errors.",
                "Slow/unindexed queries on table `transactions` (duration 4210ms) holding connection slots open, triggering swap thrashing and saturation (hypothesis requiring pg_stat_activity inspection).",
                [
                    "Run `top`, `vmstat 1 5`, and `free -h` on srv-db-jp-01 to confirm CPU %wa and swap thrashing.",
                    "Query PostgreSQL `pg_stat_activity` (read-only) to identify long-running or blocked queries.",
                    "Evaluate read-replica offloading and connection pooling (`pgbouncer`) to prevent slot exhaustion.",
                    "Monitor memory headroom to avoid Linux OOM killer termination.",
                ],
                "Escalate to Database Reliability / Platform Engineering (SEV-1) immediately.",
            )
        return (
            "System logs from srv-app-jp-02, srv-web-jp-01, and srv-cache-jp-01 show repeated ConnectionRefusedError to 10.20.4.15:6379, Redis OOM kill, PostgreSQL slot exhaustion, and HTTP 502/504 errors.",
            "Cascading microservice failure triggered by Redis cache outage and database/network degradation (observed across correlated log timestamps).",
            [
                "Restore Redis availability on srv-cache-jp-01 after investigating OOM termination.",
                "Verify network latency/packet loss on srv-edge-gw-01 and PostgreSQL connection health on srv-db-jp-01.",
                "Monitor nginx access/error logs on srv-web-jp-01 until 502/504 rates drop to zero.",
                "Ensure application retry logic uses exponential backoff and circuit breakers.",
            ],
            "Escalate to On-Call SRE and Backend Application Owner (SEV-2).",
        )

    def generate_report(
        self,
        scenario_key: str = "server_outage",
        custom_title: str | None = None,
        custom_affected_system: str | None = None,
        custom_severity: str | None = None,
        custom_status: str | None = None,
        custom_description: str | None = None,
        use_ai_enrichment: bool = True,
    ) -> dict[str, Any]:
        """Generate a complete, structured incident report with evidence and recommendations."""
        preset = SCENARIO_PRESETS.get(scenario_key, SCENARIO_PRESETS["server_outage"])
        evidence, sources = self._collect_observed_evidence(
            scenario_key if scenario_key in SCENARIO_PRESETS else None
        )
        det_desc, det_root, det_steps, det_esc = self._deterministic_analysis(scenario_key)

        incident_id = f"INC-{datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%S')}"
        title = (custom_title or "").strip() or preset["title"]
        affected_system = (custom_affected_system or "").strip() or preset["affected_system"]
        severity = (custom_severity or preset["severity"]).lower()
        if severity not in {"low", "medium", "high", "critical"}:
            severity = "high"
        status = (custom_status or preset["status"]).strip() or "Open"
        problem_description = (custom_description or "").strip() or det_desc

        ai_analysis = None
        ai_used = False
        if use_ai_enrichment:
            chat_res = self.chatbot.chat(
                message=(
                    f"Generate a concise root-cause hypothesis and escalation note for incident '{title}' "
                    f"affecting {affected_system}. Focus query: {preset['focus_query']}"
                ),
                history=[],
            )
            if chat_res.get("ollama_available"):
                ai_used = True
                ai_analysis = chat_res["answer"]

        return {
            "incident_id": incident_id,
            "timestamp": utc_now_iso(),
            "title": title,
            "problem_description": problem_description,
            "affected_system": affected_system,
            "severity": severity,
            "observed_evidence": evidence,
            "possible_root_cause": det_root,
            "recommended_troubleshooting_steps": det_steps,
            "escalation_recommendations": det_esc,
            "status": status,
            "ai_enrichment_used": ai_used,
            "ai_notes": ai_analysis,
            "evidence_sources": sources,
        }

    @staticmethod
    def to_markdown(report: dict[str, Any]) -> str:
        """Render an incident report dictionary as a clean Markdown document."""
        evidence_md = "\n".join(f"- {item}" for item in report["observed_evidence"])
        steps_md = "\n".join(
            f"{idx}. {step}" for idx, step in enumerate(report["recommended_troubleshooting_steps"], start=1)
        )
        sources_md = ", ".join(f"`{s}`" for s in report.get("evidence_sources", []))
        ai_section = (
            f"\n## AI Copilot Supplemental Analysis\n\n{report['ai_notes']}\n"
            if report.get("ai_notes")
            else "\n## AI Copilot Supplemental Analysis\n\n*Generated using deterministic evidence rules (Ollama enrichment not attached or offline).*\n"
        )
        return (
            f"# Incident Report: {report['incident_id']}\n\n"
            f"- **Date & Time (UTC):** {report['timestamp']}\n"
            f"- **Incident Title:** {report['title']}\n"
            f"- **Affected System:** {report['affected_system']}\n"
            f"- **Severity:** {str(report['severity']).upper()}\n"
            f"- **Status:** {report['status']}\n"
            f"- **Evidence Sources:** {sources_md}\n\n"
            f"## Problem Description\n\n{report['problem_description']}\n\n"
            f"## Observed Evidence\n\n{evidence_md}\n\n"
            f"## Possible Root Cause (Hypothesis)\n\n{report['possible_root_cause']}\n\n"
            f"## Recommended Troubleshooting Steps\n\n{steps_md}\n\n"
            f"## Escalation Recommendations\n\n{report['escalation_recommendations']}\n"
            f"{ai_section}"
        )

    @staticmethod
    def to_json(report: dict[str, Any]) -> str:
        """Serialize an incident report dictionary to formatted JSON."""
        return json.dumps(report, indent=2)
