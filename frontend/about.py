"""About Project page explaining architecture and four technical domains."""

from __future__ import annotations

import streamlit as st


def render_about_page() -> None:
    """Render project overview, architecture explanation, and domain integration summary."""
    st.title("About AI SystemOps Copilot")
    st.markdown(
        """
        **AI SystemOps Copilot** is an integrated, local-first IT Infrastructure Monitoring and Incident Response
        assistant designed to demonstrate **System Integration** across four core engineering domains:

        1. **Artificial Intelligence Integration (Ollama + Qwen 2.5 + LangChain + FAISS RAG)**
           - Grounded responses using Retrieval-Augmented Generation over Markdown runbooks (`knowledge_base/*.md`).
           - Separates **Observed Evidence** from **AI-Assessed Root Cause Assumptions** and acknowledges uncertainty when evidence is missing.
           - Graceful fallback mode when Ollama is offline.

        2. **Networking & Infrastructure Monitoring**
           - Tracks server availability, round-trip latency (ms), packet loss (%), CPU, and memory across simulated Tokyo-DC1 and Osaka-DC2 infrastructure (`data/servers.json`, `data/network_metrics.csv`).
           - Classifies nodes deterministically into `healthy`, `warning`, and `critical` states.

        3. **Data Engineering**
           - Cleans and normalizes heterogeneous CSV, JSON, and unstructured `.log`/`.txt` files using **Pandas** and regex pipelines.
           - Computes recurring error counts, time windows, and host distributions, and visualizes trends with **Plotly**.

        4. **Security Integration (Defensive & Read-Only)**
           - Uses deterministic Python rules on `data/security_logs.csv` to detect brute-force attempts, off-hours external logins, and unauthorized `sudo` escalation.
           - Treats uploaded logs as **untrusted data** and automatically redacts credentials, bearer tokens, JWTs, and private keys before AI prompting.

        ---
        ### Architecture Summary
        `Streamlit Frontend` -> `FastAPI REST Backend` -> `{NetworkMonitor, SecurityAnalyzer, LogAnalyzer, RAGEngine (FAISS), SystemOpsChatbot (Ollama), IncidentManager}`
        """
    )
