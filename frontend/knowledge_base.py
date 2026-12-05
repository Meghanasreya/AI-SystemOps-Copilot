"""Knowledge Base page for browsing runbooks and testing FAISS semantic retrieval."""

from __future__ import annotations

import streamlit as st

from frontend.api_client import BackendAPIError, BackendClient


def render_knowledge_base_page(client: BackendClient) -> None:
    """Render the FAISS RAG knowledge base explorer and semantic search tester."""
    st.title("RAG Knowledge Base (LangChain + FAISS)")
    st.caption(
        "Browse local Markdown troubleshooting runbooks and test semantic vector retrieval "
        "powered by FAISS and local HuggingFace embeddings."
    )

    col_search, col_rebuild = st.columns([4, 1])
    with col_rebuild:
        st.write("")
        st.write("")
        if st.button("Rebuild FAISS Index", width="stretch"):
            with st.spinner("Rebuilding FAISS vector index..."):
                try:
                    res = client.rebuild_rag_index()
                    st.success(f"Rebuilt FAISS index ({res['chunk_count']} chunks).")
                except BackendAPIError as exc:
                    st.error(str(exc))

    with col_search:
        query = st.text_input(
            "Test Semantic Vector Search",
            placeholder="e.g., How do I troubleshoot 502 Bad Gateway or Redis OOM kill?",
        )

    top_k = st.slider("Top-K Chunks to Retrieve", min_value=1, max_value=8, value=4)
    if query.strip():
        with st.spinner("Searching FAISS vector index..."):
            try:
                res = client.search_rag(query=query.strip(), top_k=top_k)
                st.markdown(
                    f"**Sufficient Evidence:** `{res['sufficient_evidence']}` | "
                    f"**Best Similarity Score:** `{res['best_similarity_score']}`"
                )
                for idx, doc in enumerate(res["documents"], start=1):
                    with st.expander(
                        f"Match #{idx}: {doc['source']} — {doc['title']} (score={doc['similarity_score']})",
                        expanded=(idx == 1),
                    ):
                        st.markdown(doc["content"])
            except BackendAPIError as exc:
                st.error(str(exc))

    st.divider()
    st.subheader("Indexed Technical Runbooks")
    try:
        docs_resp = client.list_rag_documents()
    except BackendAPIError as exc:
        st.error(str(exc))
        return

    for doc in docs_resp["documents"]:
        with st.expander(f"{doc['filename']} — {doc['title']} ({doc['char_count']} chars)"):
            st.markdown(doc["content"])
