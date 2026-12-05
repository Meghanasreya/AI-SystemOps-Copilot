"""Read-only network and server telemetry monitoring module.

Loads simulated server inventory (JSON) and time-series metrics (CSV),
cleans values with Pandas, classifies server health states, and summarizes
observed infrastructure evidence for dashboards and the AI Copilot.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pandas as pd

from utils.config import Settings, get_settings


class NetworkMonitor:
    """Processes simulated network and server infrastructure telemetry."""

    def __init__(self, settings: Settings | None = None) -> None:
        self.settings = settings or get_settings()
        self.servers_path: Path = self.settings.data_dir / "servers.json"
        self.metrics_path: Path = self.settings.data_dir / "network_metrics.csv"

    def load_servers(self) -> list[dict[str, Any]]:
        """Load server inventory from JSON and classify health deterministically."""
        if not self.servers_path.exists():
            raise FileNotFoundError(f"Server inventory file not found: {self.servers_path}")

        with self.servers_path.open("r", encoding="utf-8") as f:
            raw_servers = json.load(f)

        enriched: list[dict[str, Any]] = []
        for srv in raw_servers:
            record = dict(srv)
            health_state, issues = self.classify_server_health(record)
            record["health_state"] = health_state
            record["issues"] = issues
            record["is_simulated"] = bool(record.get("is_simulated", True))
            enriched.append(record)
        return enriched

    def load_metrics_dataframe(self) -> pd.DataFrame:
        """Load and clean time-series network metrics CSV using Pandas."""
        if not self.metrics_path.exists():
            raise FileNotFoundError(f"Network metrics file not found: {self.metrics_path}")

        df = pd.read_csv(self.metrics_path)
        numeric_cols = [
            "latency_ms",
            "packet_loss_pct",
            "cpu_pct",
            "memory_pct",
            "bandwidth_mbps",
        ]
        for col in numeric_cols:
            if col in df.columns:
                df[col] = pd.to_numeric(df[col], errors="coerce").fillna(0.0)

        if "timestamp" in df.columns:
            df["timestamp"] = pd.to_datetime(df["timestamp"], utc=True, errors="coerce")
            df = df.dropna(subset=["timestamp"]).sort_values("timestamp")

        if "status" in df.columns:
            df["status"] = df["status"].astype(str).str.strip().str.lower()

        return df.reset_index(drop=True)

    def classify_server_health(self, server: dict[str, Any]) -> tuple[str, list[str]]:
        """Classify a server into healthy, warning, or critical with observed reasons."""
        issues: list[str] = []
        status = str(server.get("status", "unknown")).lower()
        connectivity = str(server.get("connectivity", "unknown")).lower()
        cpu = float(server.get("cpu_pct", 0.0) or 0.0)
        mem = float(server.get("memory_pct", 0.0) or 0.0)
        latency = float(server.get("latency_ms", 0.0) or 0.0)
        loss = float(server.get("packet_loss_pct", 0.0) or 0.0)

        is_critical = False
        is_warning = False

        if status != "online" or connectivity == "unreachable":
            is_critical = True
            issues.append(f"Server offline / unreachable (status={status}, connectivity={connectivity})")

        if cpu >= self.settings.high_cpu_threshold:
            is_critical = True
            issues.append(f"Critical CPU utilization: {cpu:.1f}% (>= {self.settings.high_cpu_threshold:.0f}%)")
        elif cpu >= 70.0:
            is_warning = True
            issues.append(f"Elevated CPU utilization: {cpu:.1f}%")

        if mem >= self.settings.high_memory_threshold:
            is_critical = True
            issues.append(f"Critical memory utilization: {mem:.1f}% (>= {self.settings.high_memory_threshold:.0f}%)")
        elif mem >= 75.0:
            is_warning = True
            issues.append(f"Elevated memory utilization: {mem:.1f}%")

        if status == "online":
            if latency >= self.settings.high_latency_ms_threshold:
                is_critical = True
                issues.append(
                    f"High network latency: {latency:.1f} ms (>= {self.settings.high_latency_ms_threshold:.0f} ms)"
                )
            elif latency >= 80.0:
                is_warning = True
                issues.append(f"Elevated network latency: {latency:.1f} ms")

            if loss >= self.settings.packet_loss_threshold:
                is_critical = True
                issues.append(
                    f"High packet loss: {loss:.1f}% (>= {self.settings.packet_loss_threshold:.1f}%)"
                )
            elif loss >= 0.5:
                is_warning = True
                issues.append(f"Minor packet loss: {loss:.1f}%")

            if connectivity == "degraded" and not any("degraded" in i.lower() for i in issues):
                is_warning = True
                issues.append("Network connectivity degraded")

        if is_critical:
            return "critical", issues
        if is_warning:
            return "warning", issues
        return "healthy", issues

    def get_overview(self) -> dict[str, Any]:
        """Return complete network monitoring summary, server list, and time-series metrics."""
        servers = self.load_servers()
        df = self.load_metrics_dataframe()

        total_servers = len(servers)
        online_servers = [s for s in servers if str(s.get("status")).lower() == "online"]
        offline_servers = [s for s in servers if str(s.get("status")).lower() != "online"]

        healthy_count = sum(1 for s in servers if s["health_state"] == "healthy")
        warning_count = sum(1 for s in servers if s["health_state"] == "warning")
        critical_count = sum(1 for s in servers if s["health_state"] == "critical")

        avg_latency = (
            round(sum(float(s["latency_ms"]) for s in online_servers) / len(online_servers), 2)
            if online_servers
            else 0.0
        )
        avg_cpu = (
            round(sum(float(s["cpu_pct"]) for s in online_servers) / len(online_servers), 2)
            if online_servers
            else 0.0
        )
        avg_memory = (
            round(sum(float(s["memory_pct"]) for s in online_servers) / len(online_servers), 2)
            if online_servers
            else 0.0
        )
        max_packet_loss = max((float(s["packet_loss_pct"]) for s in servers), default=0.0)

        findings = [
            {
                "server_id": s["server_id"],
                "hostname": s["hostname"],
                "role": s["role"],
                "health_state": s["health_state"],
                "issues": s["issues"],
            }
            for s in servers
            if s["issues"]
        ]

        history_df = df.copy()
        if "timestamp" in history_df.columns:
            history_df["timestamp"] = history_df["timestamp"].dt.strftime("%Y-%m-%dT%H:%M:%SZ")

        return {
            "is_simulated": True,
            "data_source_note": "Simulated infrastructure telemetry from data/servers.json and data/network_metrics.csv",
            "summary": {
                "total_servers": total_servers,
                "online_servers": len(online_servers),
                "offline_servers": len(offline_servers),
                "healthy_count": healthy_count,
                "warning_count": warning_count,
                "critical_count": critical_count,
                "avg_latency_ms": avg_latency,
                "avg_cpu_pct": avg_cpu,
                "avg_memory_pct": avg_memory,
                "max_packet_loss_pct": round(max_packet_loss, 2),
            },
            "servers": servers,
            "findings": findings,
            "metrics_history": history_df.to_dict(orient="records"),
        }

    def build_context_summary(self) -> str:
        """Build a concise, factual summary of observed network & server state for the AI Copilot."""
        overview = self.get_overview()
        summary = overview["summary"]
        lines = [
            "[SIMULATED INFRASTRUCTURE TELEMETRY - OBSERVED SNAPSHOT]",
            (
                f"Servers: {summary['total_servers']} total | "
                f"{summary['online_servers']} online | {summary['offline_servers']} offline | "
                f"States: {summary['healthy_count']} healthy, {summary['warning_count']} warning, "
                f"{summary['critical_count']} critical | Avg Online Latency: {summary['avg_latency_ms']} ms"
            ),
        ]
        for s in overview["servers"]:
            issue_str = "; ".join(s["issues"]) if s["issues"] else "No active anomalies"
            lines.append(
                f"- {s['server_id']} ({s['hostname']}, {s['role']}, {s['region']}, IP {s['ip_address']}): "
                f"status={s['status']}, connectivity={s['connectivity']}, health={s['health_state'].upper()}, "
                f"CPU={s['cpu_pct']}%, MEM={s['memory_pct']}%, RTT={s['latency_ms']}ms, "
                f"Loss={s['packet_loss_pct']}% | Findings: {issue_str}"
            )
        return "\n".join(lines)

    def build_compact_context(self, query: str = "") -> str:
        """Return a token-efficient network snapshot with only relevant or unhealthy nodes."""
        overview = self.get_overview()
        summary = overview["summary"]
        q_lower = query.lower()
        lines = [
            (
                f"[TELEMETRY] {summary['total_servers']} servers "
                f"({summary['online_servers']} online, {summary['offline_servers']} offline; "
                f"healthy={summary['healthy_count']}, warn={summary['warning_count']}, "
                f"crit={summary['critical_count']}; avg_rtt={summary['avg_latency_ms']}ms)"
            )
        ]
        for s in overview["servers"]:
            mentioned = s["server_id"].lower() in q_lower or s["hostname"].lower() in q_lower
            if s["health_state"] == "healthy" and not mentioned:
                continue
            issue_str = "; ".join(s["issues"]) if s["issues"] else "healthy"
            lines.append(
                f"- {s['server_id']} ({s['role']}, {s['ip_address']}): "
                f"status={s['status']}, conn={s['connectivity']}, health={s['health_state'].upper()}, "
                f"CPU={s['cpu_pct']}%, MEM={s['memory_pct']}%, RTT={s['latency_ms']}ms, "
                f"Loss={s['packet_loss_pct']}% | {issue_str}"
            )
        return "\n".join(lines)
