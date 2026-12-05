"""Overview Dashboard page for AI SystemOps Copilot."""

from __future__ import annotations

import pandas as pd
import plotly.express as px
import streamlit as st

from frontend.api_client import BackendAPIError, BackendClient


def _kpi_card(label: str, value: str, subtext: str = "", color: str = "#38bdf8") -> None:
    st.markdown(
        f"""
        <div class="ops-card">
            <div class="ops-metric-label">{label}</div>
            <div class="ops-metric-value" style="color: {color};">{value}</div>
            <div class="ops-metric-sub">{subtext}</div>
        </div>
        """,
        unsafe_allow_html=True,
    )


def render_dashboard_page(client: BackendClient, selected_model: str = "qwen2.5:3b") -> None:
    """Render the enterprise infrastructure overview dashboard."""
    st.title("Infrastructure Overview Dashboard")
    st.markdown(
        '<div class="sim-banner"><strong>Simulated Telemetry Mode:</strong> '
        "Server metrics and security logs are realistic synthetic datasets loaded from "
        "<code>data/</code> for safe, read-only demonstration.</div>",
        unsafe_allow_html=True,
    )

    try:
        health = client.health(model=selected_model)
        net = client.get_network_overview()
        sec = client.get_security_alerts()
        logs = client.get_default_logs()
    except BackendAPIError as exc:
        st.error(str(exc))
        return

    ollama_info = health.get("ollama", {})
    ollama_reachable = bool(ollama_info.get("reachable"))
    model_ready = bool(ollama_info.get("model_available"))
    installed_models = ", ".join(ollama_info.get("installed_models", [])) or "None"
    ai_status_label = (
        f"Connected · Active Model: {selected_model}"
        if ollama_reachable and model_ready
        else f"Connected · Model '{selected_model}' Not Found"
        if ollama_reachable
        else "Offline (Fallback Mode Active)"
    )
    ai_badge_cls = "badge-healthy" if (ollama_reachable and model_ready) else "badge-warning"
    st.markdown(
        f"""
        <div class="ops-card">
            <span class="ops-badge {ai_badge_cls}">AI ENGINE: {ai_status_label}</span>
            <span style="margin-left:12px; font-size:0.86rem; color:#94a3b8;">
                Ollama Endpoint: <code>{ollama_info.get('base_url', 'http://localhost:11434')}</code> |
                Available Local Models: <code>{installed_models}</code>
            </span>
        </div>
        """,
        unsafe_allow_html=True,
    )

    ns = net["summary"]
    ss = sec["summary"]
    ls = logs["statistics"]
    critical_incidents = ns["critical_count"] + ss["severity_counts"]["critical"]

    # Top KPI row
    c1, c2, c3, c4, c5 = st.columns(5)
    with c1:
        _kpi_card("Total Servers", str(ns["total_servers"]), "Tokyo-DC1 & Osaka-DC2", "#38bdf8")
    with c2:
        _kpi_card(
            "Online / Offline",
            f"{ns['online_servers']} / {ns['offline_servers']}",
            f"{ns['healthy_count']} healthy · {ns['warning_count']} warn",
            "#10b981" if ns["offline_servers"] == 0 else "#f59e0b",
        )
    with c3:
        _kpi_card(
            "Active Security Alerts",
            str(ss["total_alerts"]),
            f"Critical: {ss['severity_counts']['critical']} · High: {ss['severity_counts']['high']}",
            "#f87171" if ss["severity_counts"]["critical"] > 0 else "#38bdf8",
        )
    with c4:
        _kpi_card(
            "Critical Findings",
            str(critical_incidents),
            "Infra + Security Critical",
            "#ef4444" if critical_incidents > 0 else "#10b981",
        )
    with c5:
        _kpi_card(
            "Avg Network Latency",
            f"{ns['avg_latency_ms']} ms",
            f"Max Packet Loss: {ns['max_packet_loss_pct']}%",
            "#22d3ee" if ns["avg_latency_ms"] < 100 else "#fbbf24",
        )

    # Charts Row: CPU & Memory Utilization across servers
    st.subheader("CPU & Memory Utilization by Server")
    servers_df = pd.DataFrame(net["servers"])
    if not servers_df.empty:
        col_left, col_right = st.columns(2)
        with col_left:
            fig_cpu = px.bar(
                servers_df,
                x="server_id",
                y="cpu_pct",
                color="health_state",
                color_discrete_map={
                    "healthy": "#10b981",
                    "warning": "#f59e0b",
                    "critical": "#ef4444",
                },
                title="CPU Utilization (%)",
                labels={"server_id": "Server", "cpu_pct": "CPU %"},
            )
            fig_cpu.update_layout(
                template="plotly_dark",
                paper_bgcolor="#0c1628",
                plot_bgcolor="#0c1628",
                height=340,
                margin=dict(l=20, r=20, t=45, b=20),
            )
            st.plotly_chart(fig_cpu, width="stretch")

        with col_right:
            fig_mem = px.bar(
                servers_df,
                x="server_id",
                y="memory_pct",
                color="health_state",
                color_discrete_map={
                    "healthy": "#10b981",
                    "warning": "#f59e0b",
                    "critical": "#ef4444",
                },
                title="Memory Utilization (%)",
                labels={"server_id": "Server", "memory_pct": "Memory %"},
            )
            fig_mem.update_layout(
                template="plotly_dark",
                paper_bgcolor="#0c1628",
                plot_bgcolor="#0c1628",
                height=340,
                margin=dict(l=20, r=20, t=45, b=20),
            )
            st.plotly_chart(fig_mem, width="stretch")

    # Server Health Table
    st.subheader("Server Health Matrix")
    display_cols = [
        "server_id",
        "hostname",
        "role",
        "region",
        "status",
        "connectivity",
        "health_state",
        "cpu_pct",
        "memory_pct",
        "latency_ms",
        "packet_loss_pct",
    ]
    available_cols = [c for c in display_cols if c in servers_df.columns]
    st.dataframe(servers_df[available_cols], width="stretch", hide_index=True)

    # Recent System Logs & Active Findings
    col_logs, col_alerts = st.columns(2)
    with col_logs:
        st.subheader(f"Recent System Logs ({ls['critical_count']} Critical, {ls['error_count']} Error)")
        issue_df = pd.DataFrame(logs["issue_entries"][:10])
        if not issue_df.empty:
            st.dataframe(
                issue_df[["timestamp", "severity", "host", "service", "message"]],
                width="stretch",
                hide_index=True,
            )
    with col_alerts:
        st.subheader("Top Active Security Alerts")
        for alert in sec["alerts"][:4]:
            sev = alert["severity"]
            badge_cls = (
                "badge-critical"
                if sev == "critical"
                else "badge-warning"
                if sev in {"high", "medium"}
                else "badge-info"
            )
            st.markdown(
                f"""
                <div class="ops-card">
                    <span class="ops-badge {badge_cls}">{sev.upper()}</span>
                    <strong style="margin-left:8px;">{alert['rule_name']}</strong><br/>
                    <span style="font-size:0.85rem; color:#cbd5e1;">{alert['evidence']}</span>
                </div>
                """,
                unsafe_allow_html=True,
            )
