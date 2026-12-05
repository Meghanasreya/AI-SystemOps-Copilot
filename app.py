"""Main Streamlit entry point for AI SystemOps Copilot."""

from __future__ import annotations

from pathlib import Path

import streamlit as st

from frontend.about import render_about_page
from frontend.api_client import BackendAPIError, BackendClient
from frontend.chat import render_chat_page
from frontend.dashboard import render_dashboard_page
from frontend.knowledge_base import render_knowledge_base_page
from frontend.logs import render_logs_page
from frontend.network import render_network_page
from frontend.reports import render_reports_page
from frontend.security import render_security_page
from utils.config import get_settings

st.set_page_config(
    page_title="AI SystemOps Copilot",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)


def _inject_custom_css() -> None:
    css_path = Path(__file__).resolve().parent / "assets" / "styles.css"
    if css_path.exists():
        st.markdown(f"<style>{css_path.read_text(encoding='utf-8')}</style>", unsafe_allow_html=True)


def main() -> None:
    _inject_custom_css()
    settings = get_settings()
    client = BackendClient(base_url=settings.backend_url)

    with st.sidebar:
        st.markdown("## AI SystemOps Copilot")
        st.caption("Infrastructure Monitoring & Incident Response")

        nav_pages = [
            "Overview Dashboard",
            "AI Copilot",
            "Network Monitor",
            "Security Center",
            "Log Analyzer",
            "Knowledge Base",
            "Incident Reports",
            "About Project",
        ]
        selected_page = st.radio("Navigation", nav_pages, label_visibility="collapsed")

        st.divider()
        model_choice = st.selectbox(
            "Local Ollama Model",
            options=["qwen2.5:3b", "qwen2.5:1.5b"],
            index=0 if settings.ollama_model == "qwen2.5:3b" else 1,
            help="Use qwen2.5:1.5b on low-RAM (4-8 GB) laptops.",
        )

        # Live Backend & Ollama health indicator
        try:
            health = client.health(model=model_choice)
            st.success("FastAPI Backend: Connected")
            ollama_info = health.get("ollama", {})
            if ollama_info.get("reachable"):
                if ollama_info.get("model_available"):
                    st.success(f"Ollama ({model_choice}): Ready")
                else:
                    st.warning(
                        f"Ollama connected, but `{model_choice}` not pulled. "
                        f"Run: `ollama pull {model_choice}`"
                    )
            else:
                st.warning("Ollama: Offline (Fallback Mode Active)")
        except BackendAPIError:
            st.error("FastAPI Backend: Disconnected")
            st.code("uvicorn backend.main:app --reload", language="bash")

        st.caption("All operations are strictly read-only. Telemetry & security datasets are simulated.")

    if selected_page == "Overview Dashboard":
        render_dashboard_page(client, selected_model=model_choice)
    elif selected_page == "AI Copilot":
        render_chat_page(client, selected_model=model_choice)
    elif selected_page == "Network Monitor":
        render_network_page(client)
    elif selected_page == "Security Center":
        render_security_page(client, selected_model=model_choice)
    elif selected_page == "Log Analyzer":
        render_logs_page(client, selected_model=model_choice)
    elif selected_page == "Knowledge Base":
        render_knowledge_base_page(client)
    elif selected_page == "Incident Reports":
        render_reports_page(client, selected_model=model_choice)
    elif selected_page == "About Project":
        render_about_page()


if __name__ == "__main__":
    main()
