"""System Log Analyzer page supporting TXT, LOG, and CSV uploads with secret redaction."""

from __future__ import annotations

import pandas as pd
import plotly.express as px
import streamlit as st

from frontend.api_client import BackendAPIError, BackendClient


def render_logs_page(client: BackendClient, selected_model: str) -> None:
    """Render system log uploader, statistics, secret redaction summary, and AI explanation."""
    st.title("System Log Analyzer")
    st.caption(
        "Upload `.txt`, `.log`, or `.csv` files (treated strictly as untrusted data; secrets/tokens are automatically redacted) "
        "or inspect the built-in sample `data/system_logs.log`."
    )

    uploaded_file = st.file_uploader(
        "Upload System Log File (TXT, LOG, CSV)",
        type=["txt", "log", "csv"],
    )
    run_ai = st.checkbox("Generate AI Root-Cause Explanation after parsing", value=True)

    analysis_data = None
    ai_explanation = None

    if uploaded_file is not None:
        if st.button("Analyze Uploaded Log File", type="primary"):
            with st.spinner(f"Parsing, redacting secrets, and analyzing `{uploaded_file.name}`..."):
                try:
                    resp = client.analyze_uploaded_log(
                        filename=uploaded_file.name,
                        file_bytes=uploaded_file.getvalue(),
                        explain=run_ai,
                        model=selected_model,
                    )
                    st.session_state["log_analysis_result"] = resp["analysis"]
                    st.session_state["log_ai_explanation"] = resp.get("ai_explanation")
                    # Save sanitized summary so AI Copilot can reference uploaded logs too
                    stats = resp["analysis"]["statistics"]
                    top_issues = "\n".join(
                        f"- ({i['count']}x) [{i['severity']}] {i['host']} {i['service']}: {i['message']}"
                        for i in resp["analysis"]["recurring_issues"][:6]
                    )
                    st.session_state["latest_uploaded_log_summary"] = (
                        f"[UPLOADED LOG: {resp['analysis']['filename']}]\n"
                        f"Lines: {stats['total_lines']}, Critical: {stats['critical_count']}, "
                        f"Errors: {stats['error_count']}, Warnings: {stats['warning_count']}\n"
                        f"{top_issues}"
                    )
                except BackendAPIError as exc:
                    st.error(str(exc))

    col_btn1, col_btn2 = st.columns([1, 3])
    with col_btn1:
        if st.button("Load Sample system_logs.log"):
            try:
                st.session_state["log_analysis_result"] = client.get_default_logs()
                st.session_state["log_ai_explanation"] = None
            except BackendAPIError as exc:
                st.error(str(exc))

    if "log_analysis_result" not in st.session_state:
        try:
            st.session_state["log_analysis_result"] = client.get_default_logs()
        except BackendAPIError as exc:
            st.error(str(exc))
            return

    analysis_data = st.session_state["log_analysis_result"]
    ai_explanation = st.session_state.get("log_ai_explanation")
    stats = analysis_data["statistics"]

    st.subheader(f"Log Statistics: `{analysis_data['filename']}`")
    c1, c2, c3, c4, c5 = st.columns(5)
    c1.metric("Total Lines", stats["total_lines"])
    c2.metric("Critical", stats["critical_count"])
    c3.metric("Errors", stats["error_count"])
    c4.metric("Warnings", stats["warning_count"])
    c5.metric("Lines Redacted", stats["redacted_lines"])

    st.caption(
        f"Time Range: `{stats['time_range']['start']}` to `{stats['time_range']['end']}` | "
        f"Affected Hosts: `{', '.join(stats['affected_hosts']) or 'N/A'}`"
    )

    sev_chart_df = pd.DataFrame(
        [
            {"Severity": "CRITICAL", "Count": stats["critical_count"]},
            {"Severity": "ERROR", "Count": stats["error_count"]},
            {"Severity": "WARNING", "Count": stats["warning_count"]},
            {"Severity": "INFO", "Count": stats["info_count"]},
            {"Severity": "DEBUG", "Count": stats["debug_count"]},
        ]
    )
    fig = px.bar(
        sev_chart_df,
        x="Severity",
        y="Count",
        color="Severity",
        color_discrete_map={
            "CRITICAL": "#ef4444",
            "ERROR": "#f97316",
            "WARNING": "#f59e0b",
            "INFO": "#38bdf8",
            "DEBUG": "#64748b",
        },
        title="Log Entries by Severity Level",
    )
    fig.update_layout(
        template="plotly_dark",
        paper_bgcolor="#0c1628",
        plot_bgcolor="#0c1628",
        height=300,
    )
    st.plotly_chart(fig, width="stretch")

    st.subheader("Top Recurring Errors & Warnings")
    rec_df = pd.DataFrame(analysis_data["recurring_issues"])
    if not rec_df.empty:
        st.dataframe(rec_df, width="stretch", hide_index=True)
    else:
        st.info("No recurring errors or warnings detected.")

    if ai_explanation:
        st.subheader("AI Root-Cause & Troubleshooting Explanation")
        if not ai_explanation.get("ollama_available", False):
            st.warning("Ollama unavailable; displaying deterministic evidence fallback.")
        st.markdown(ai_explanation["answer"])
    elif st.button("Explain Current Log Summary with AI"):
        with st.spinner(f"Querying {selected_model} for log root-cause analysis..."):
            try:
                summary_txt = (
                    f"[LOG FILE: {analysis_data['filename']}]\n"
                    f"Critical: {stats['critical_count']}, Errors: {stats['error_count']}, Warnings: {stats['warning_count']}\n"
                    + "\n".join(
                        f"- ({i['count']}x) [{i['severity']}] {i['host']} {i['service']}: {i['message']}"
                        for i in analysis_data["recurring_issues"][:8]
                    )
                )
                ai_res = client.chat(
                    message="Explain possible root causes and recommended read-only troubleshooting steps for these system logs.",
                    history=[],
                    model=selected_model,
                    extra_log_summary=summary_txt,
                )
                st.markdown(ai_res["answer"])
            except BackendAPIError as exc:
                st.error(str(exc))

    with st.expander("Sanitized Parsed Log Entries (Secrets Redacted)"):
        st.dataframe(pd.DataFrame(analysis_data["entries"]), width="stretch", hide_index=True)
