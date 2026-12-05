"""Security Center page displaying deterministic rule alerts and AI defensive guidance."""

from __future__ import annotations

import pandas as pd
import plotly.express as px
import streamlit as st

from frontend.api_client import BackendAPIError, BackendClient


def render_security_page(client: BackendClient, selected_model: str) -> None:
    """Render deterministic security alert detection and AI defensive explanations."""
    st.title("Security Integration Center")
    st.markdown(
        '<div class="sim-banner"><strong>Defensive Security Integration:</strong> '
        "Detection uses <b>deterministic Python rules</b> on <code>data/security_logs.csv</code>; "
        "the local LLM provides defensive explanations and remediation steps only.</div>",
        unsafe_allow_html=True,
    )

    try:
        sec = client.get_security_alerts()
    except BackendAPIError as exc:
        st.error(str(exc))
        return

    summary = sec["summary"]
    sc = summary["severity_counts"]

    k1, k2, k3, k4, k5 = st.columns(5)
    k1.metric("Total Auth Events", summary["total_events"])
    k2.metric("Failed Attempts", summary["failed_events"])
    k3.metric("Critical Alerts", sc["critical"])
    k4.metric("High Alerts", sc["high"])
    k5.metric("Medium / Low", f"{sc['medium']} / {sc['low']}")

    # Severity distribution chart
    sev_df = pd.DataFrame(
        [
            {"Severity": "Critical", "Count": sc["critical"]},
            {"Severity": "High", "Count": sc["high"]},
            {"Severity": "Medium", "Count": sc["medium"]},
            {"Severity": "Low", "Count": sc["low"]},
        ]
    )
    fig = px.bar(
        sev_df,
        x="Severity",
        y="Count",
        color="Severity",
        color_discrete_map={
            "Critical": "#ef4444",
            "High": "#f97316",
            "Medium": "#f59e0b",
            "Low": "#06b6d4",
        },
        title="Security Alerts by Severity",
    )
    fig.update_layout(
        template="plotly_dark",
        paper_bgcolor="#0c1628",
        plot_bgcolor="#0c1628",
        height=300,
    )
    st.plotly_chart(fig, width="stretch")

    st.subheader("Detected Security Alerts (Deterministic Rule Engine)")
    sev_filter = st.multiselect(
        "Filter by Severity",
        ["critical", "high", "medium", "low"],
        default=["critical", "high", "medium", "low"],
    )
    for alert in sec["alerts"]:
        if alert["severity"] not in sev_filter:
            continue
        sev = alert["severity"]
        badge_cls = (
            "badge-critical"
            if sev == "critical"
            else "badge-warning"
            if sev in {"high", "medium"}
            else "badge-info"
        )
        actions_html = "".join(f"<li>{act}</li>" for act in alert["recommended_defensive_actions"])
        st.markdown(
            f"""
            <div class="ops-card">
                <span class="ops-badge {badge_cls}">{sev.upper()}</span>
                <strong style="margin-left:8px;">{alert['rule_name']}</strong>
                <span style="color:#94a3b8;">({alert['alert_id']})</span><br/>
                <span style="font-size:0.86rem; color:#e2e8f0;">
                    Source IP: <code>{alert['source_ip']}</code> -> Target: <code>{alert['target_server']}</code> |
                    Events: <b>{alert['event_count']}</b> | Window: {alert['first_seen']} to {alert['last_seen']}
                </span><br/>
                <p style="margin:0.45rem 0; color:#cbd5e1; font-size:0.9rem;"><b>Observed Evidence:</b> {alert['evidence']}</p>
                <div style="font-size:0.85rem; color:#34d399;">
                    <b>Recommended Defensive Actions:</b>
                    <ul style="margin-top:0.2rem; margin-bottom:0;">{actions_html}</ul>
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )

    st.subheader("AI Security Analyst Explanation")
    if st.button("Generate AI Defensive Briefing", type="primary"):
        with st.spinner(f"Analyzing security alerts with {selected_model}..."):
            try:
                ai_res = client.explain_security_alerts(model=selected_model)
                if not ai_res.get("ollama_available", False):
                    st.warning("Ollama unavailable; showing deterministic evidence fallback.")
                st.markdown(ai_res["answer"])
            except BackendAPIError as exc:
                st.error(str(exc))

    with st.expander("Raw Simulated Security Event Log Table"):
        st.dataframe(pd.DataFrame(sec["events"]), width="stretch", hide_index=True)
