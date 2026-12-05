"""Network Monitoring page displaying simulated server & link telemetry."""

from __future__ import annotations

import pandas as pd
import plotly.express as px
import streamlit as st

from frontend.api_client import BackendAPIError, BackendClient


def render_network_page(client: BackendClient) -> None:
    """Render network latency, packet loss, availability, and resource utilization."""
    st.title("Network & Infrastructure Monitor")
    st.markdown(
        '<div class="sim-banner"><strong>Simulated Network Data:</strong> '
        "Displays synthetic multi-region telemetry (Tokyo-DC1 & Osaka-DC2) from "
        "<code>data/servers.json</code> and <code>data/network_metrics.csv</code>.</div>",
        unsafe_allow_html=True,
    )

    try:
        data = client.get_network_overview()
    except BackendAPIError as exc:
        st.error(str(exc))
        return

    summary = data["summary"]
    servers_df = pd.DataFrame(data["servers"])
    history_df = pd.DataFrame(data["metrics_history"])

    m1, m2, m3, m4 = st.columns(4)
    m1.metric("Healthy Nodes", summary["healthy_count"])
    m2.metric("Warning Nodes", summary["warning_count"])
    m3.metric("Critical Nodes", summary["critical_count"])
    m4.metric("Avg Online RTT", f"{summary['avg_latency_ms']:.1f} ms")

    # Server filter
    regions = ["All"] + sorted(servers_df["region"].dropna().unique().tolist())
    selected_region = st.selectbox("Filter by Region", regions)
    filtered_servers = (
        servers_df if selected_region == "All" else servers_df[servers_df["region"] == selected_region]
    )

    st.subheader("Node Health & Connectivity Status")
    for _, row in filtered_servers.iterrows():
        state = row["health_state"]
        badge_cls = (
            "badge-healthy"
            if state == "healthy"
            else "badge-warning"
            if state == "warning"
            else "badge-critical"
        )
        issues_txt = "; ".join(row["issues"]) if row["issues"] else "Operating within normal thresholds"
        st.markdown(
            f"""
            <div class="ops-card">
                <span class="ops-badge {badge_cls}">{state.upper()}</span>
                <strong style="margin-left:8px;">{row['server_id']}</strong>
                <span style="color:#94a3b8;">({row['hostname']} · {row['role']} · IP {row['ip_address']})</span><br/>
                <span style="font-size:0.86rem; color:#cbd5e1;">
                    Status: <b>{row['status']}</b> | Connectivity: <b>{row['connectivity']}</b> |
                    RTT: <b>{row['latency_ms']} ms</b> | Loss: <b>{row['packet_loss_pct']}%</b> |
                    CPU: <b>{row['cpu_pct']}%</b> | Memory: <b>{row['memory_pct']}%</b>
                </span><br/>
                <span style="font-size:0.84rem; color:#38bdf8;">Observed Findings: {issues_txt}</span>
            </div>
            """,
            unsafe_allow_html=True,
        )

    if not history_df.empty:
        st.subheader("Time-Series Network Latency & Packet Loss Trends")
        c1, c2 = st.columns(2)
        with c1:
            fig_lat = px.line(
                history_df,
                x="timestamp",
                y="latency_ms",
                color="server_id",
                markers=True,
                title="Network Latency (ms) Over Time",
            )
            fig_lat.update_layout(
                template="plotly_dark",
                paper_bgcolor="#0c1628",
                plot_bgcolor="#0c1628",
                height=360,
            )
            st.plotly_chart(fig_lat, width="stretch")

        with c2:
            fig_loss = px.line(
                history_df,
                x="timestamp",
                y="packet_loss_pct",
                color="server_id",
                markers=True,
                title="Packet Loss (%) Over Time",
            )
            fig_loss.update_layout(
                template="plotly_dark",
                paper_bgcolor="#0c1628",
                plot_bgcolor="#0c1628",
                height=360,
            )
            st.plotly_chart(fig_loss, width="stretch")
