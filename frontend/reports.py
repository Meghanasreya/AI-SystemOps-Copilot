"""Incident Reports generator page with Markdown and JSON export."""

from __future__ import annotations

import streamlit as st

from frontend.api_client import BackendAPIError, BackendClient


def render_reports_page(client: BackendClient, selected_model: str) -> None:
    """Render structured incident report generation and download UI."""
    st.title("Incident Report Generator")
    st.caption(
        "Combines observed telemetry, security alerts, and system logs with AI analysis "
        "to produce downloadable Markdown and JSON incident reports."
    )

    try:
        presets_resp = client.get_incident_presets()
        presets = presets_resp["presets"]
    except BackendAPIError as exc:
        st.error(str(exc))
        return

    preset_keys = list(presets.keys())
    selected_key = st.selectbox(
        "Select Demonstration Scenario",
        options=preset_keys,
        format_func=lambda k: presets[k]["label"],
    )
    active_preset = presets[selected_key]

    with st.expander("Customize Report Fields (Optional)"):
        custom_title = st.text_input("Incident Title", value=active_preset["title"])
        custom_affected = st.text_input("Affected System", value=active_preset["affected_system"])
        col_s1, col_s2 = st.columns(2)
        with col_s1:
            sev_options = ["low", "medium", "high", "critical"]
            custom_severity = st.selectbox(
                "Severity",
                sev_options,
                index=sev_options.index(active_preset["severity"]),
            )
        with col_s2:
            status_options = ["Open", "Investigating", "Mitigated", "Resolved"]
            default_idx = (
                status_options.index(active_preset["status"])
                if active_preset["status"] in status_options
                else 0
            )
            custom_status = st.selectbox("Incident Status", status_options, index=default_idx)
        custom_description = st.text_area("Problem Description Override (leave blank for auto)", value="")
        use_ai = st.checkbox(f"Include AI Copilot Supplemental Analysis ({selected_model})", value=True)

    if st.button("Generate Incident Report", type="primary"):
        payload = {
            "scenario_key": selected_key,
            "custom_title": custom_title,
            "custom_affected_system": custom_affected,
            "custom_severity": custom_severity,
            "custom_status": custom_status,
            "custom_description": custom_description or None,
            "use_ai_enrichment": use_ai,
        }
        with st.spinner("Compiling observed evidence and generating incident report..."):
            try:
                res = client.generate_incident(payload)
                st.session_state["generated_incident"] = res
            except BackendAPIError as exc:
                st.error(str(exc))
                return

    if "generated_incident" in st.session_state:
        res = st.session_state["generated_incident"]
        report = res["report"]
        md_text = res["markdown"]
        json_text = res["json"]

        st.success(f"Generated Incident Report `{report['incident_id']}` (Severity: {report['severity'].upper()})")

        d1, d2 = st.columns(2)
        with d1:
            st.download_button(
                label="Download Report (.md)",
                data=md_text,
                file_name=f"{report['incident_id']}.md",
                mime="text/markdown",
                width="stretch",
            )
        with d2:
            st.download_button(
                label="Download Report (.json)",
                data=json_text,
                file_name=f"{report['incident_id']}.json",
                mime="application/json",
                width="stretch",
            )

        tab_md, tab_json = st.tabs(["Formatted Markdown Preview", "Structured JSON Preview"])
        with tab_md:
            st.markdown(md_text)
        with tab_json:
            st.code(json_text, language="json")
