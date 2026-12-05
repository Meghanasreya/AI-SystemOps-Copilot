"""AI IT Support Copilot chat page with streaming, deduplication, and submission locking."""

from __future__ import annotations

from typing import Any

import streamlit as st

from frontend.api_client import BackendAPIError, BackendClient

_SUGGESTED_PROMPTS = [
    "Why is my network slow?",
    "Which server is offline and what services are impacted?",
    "Which server has high CPU and memory utilization?",
    "Are there any brute-force or unusual login security alerts?",
    "Explain the recurring errors in system_logs.log and recommend troubleshooting steps.",
]


def _render_sources_expander(msg: dict[str, Any], default_model: str) -> None:
    sources = msg.get("sources") or []
    if not sources:
        return
    with st.expander("Retrieved Knowledge Base Sources & Evidence Snapshot"):
        if not msg.get("ollama_available", True):
            st.warning(
                "Ollama was unreachable or failed for this turn; deterministic evidence fallback was shown."
            )
        elapsed = msg.get("elapsed_seconds")
        timing_str = f" | Time: `{elapsed}s`" if elapsed is not None else ""
        st.caption(
            f"Model: `{msg.get('model_used', default_model)}` | "
            f"Sufficient KB Evidence: `{msg.get('sufficient_kb_evidence')}`{timing_str}"
        )
        for src in sources:
            st.markdown(
                f"**{src['source']}** (`{src['title']}`, similarity `{src['similarity_score']}`)"
            )
            st.code(src["content"], language="markdown")


def _queue_prompt(prompt_text: str) -> None:
    """Safely queue one user prompt only when no generation is active."""
    cleaned = prompt_text.strip()
    if not cleaned:
        return
    if st.session_state.get("is_generating"):
        return
    if st.session_state.get("pending_prompt") == cleaned:
        return

    st.session_state.chat_messages.append({"role": "user", "content": cleaned})
    st.session_state.pending_prompt = cleaned
    st.session_state.is_generating = True
    st.rerun()


def render_chat_page(client: BackendClient, selected_model: str) -> None:
    """Render the streaming AI SystemOps Copilot chatbot interface."""
    st.title("AI SystemOps Copilot")
    st.caption(
        "Retrieves query-relevant telemetry, security alerts, sanitized logs, and FAISS runbooks, "
        "then streams live responses from local Ollama."
    )

    st.session_state.setdefault("chat_messages", [])
    st.session_state.setdefault("is_generating", False)
    st.session_state.setdefault("pending_prompt", None)

    is_busy = bool(st.session_state.is_generating)

    top_col1, top_col2 = st.columns([4, 1])
    with top_col1:
        st.markdown("**Quick Interview Demo Prompts:**")
    with top_col2:
        if st.button("Clear Conversation", width="stretch", disabled=is_busy):
            st.session_state.chat_messages = []
            st.session_state.pending_prompt = None
            st.session_state.is_generating = False
            st.rerun()

    # Quick prompt buttons (disabled while generating to prevent duplicate requests)
    btn_cols = st.columns(len(_SUGGESTED_PROMPTS))
    for idx, prompt_text in enumerate(_SUGGESTED_PROMPTS):
        with btn_cols[idx]:
            short_label = prompt_text.split("?")[0][:28] + "..."
            if st.button(
                short_label,
                key=f"quick_prompt_{idx}",
                help=prompt_text,
                width="stretch",
                disabled=is_busy,
            ):
                _queue_prompt(prompt_text)

    if is_busy:
        st.info(
            f"Streaming response from `{selected_model}`... Repeated submissions are disabled until generation completes."
        )

    # Display conversation history
    for msg in st.session_state.chat_messages:
        with st.chat_message(msg["role"]):
            if msg.get("error_banner"):
                st.error(msg["error_banner"])
            st.markdown(msg["content"])
            if msg["role"] == "assistant":
                _render_sources_expander(msg, selected_model)

    # Chat input (disabled while generating)
    user_input = st.chat_input(
        "Ask about network latency, server outages, security alerts, or system logs...",
        disabled=is_busy,
    )
    if user_input and not is_busy:
        _queue_prompt(user_input)

    # Process the single queued prompt via NDJSON streaming
    pending_prompt = st.session_state.get("pending_prompt")
    if is_busy and pending_prompt:
        # History excludes the newly appended pending user turn
        history_payload = [
            {"role": m["role"], "content": m["content"]}
            for m in st.session_state.chat_messages[:-1]
            if m.get("role") in {"user", "assistant"} and m.get("content")
        ]

        assistant_record: dict[str, Any] = {
            "role": "assistant",
            "content": "",
            "sources": [],
            "ollama_available": True,
            "model_used": selected_model,
            "sufficient_kb_evidence": False,
            "elapsed_seconds": None,
            "error_banner": None,
        }

        with st.chat_message("assistant"):
            status_slot = st.empty()
            stream_slot = st.empty()
            status_slot.caption(f"Retrieving relevant telemetry & FAISS runbooks for `{selected_model}`...")

            accumulated: list[str] = []
            try:
                extra_log = st.session_state.get("latest_uploaded_log_summary")
                for event in client.stream_chat(
                    message=pending_prompt,
                    history=history_payload,
                    model=selected_model,
                    extra_log_summary=extra_log,
                ):
                    ev_type = event.get("type")
                    if ev_type == "metadata":
                        assistant_record["sources"] = event.get("source_documents", [])
                        assistant_record["model_used"] = event.get("model_used", selected_model)
                        assistant_record["sufficient_kb_evidence"] = event.get(
                            "sufficient_kb_evidence", False
                        )
                        status_slot.caption(f"Generating response with `{assistant_record['model_used']}`...")
                    elif ev_type == "token":
                        accumulated.append(event.get("content", ""))
                        stream_slot.markdown("".join(accumulated) + " ▌")
                    elif ev_type == "done":
                        assistant_record["ollama_available"] = True
                        assistant_record["elapsed_seconds"] = event.get("elapsed_seconds")
                        status_slot.empty()
                        final_text = "".join(accumulated).strip()
                        stream_slot.markdown(final_text)
                        assistant_record["content"] = final_text
                    elif ev_type == "error":
                        status_slot.empty()
                        err_msg = event.get("error", "Unknown Ollama inference error.")
                        assistant_record["ollama_available"] = False
                        assistant_record["elapsed_seconds"] = event.get("elapsed_seconds")
                        assistant_record["error_banner"] = f"AI Inference Error: {err_msg}"
                        fallback_text = event.get("fallback") or (
                            f"Inference failed: `{err_msg}`. Verify Ollama is running (`ollama serve`)."
                        )
                        assistant_record["content"] = fallback_text
                        st.error(assistant_record["error_banner"])
                        stream_slot.markdown(fallback_text)

                if not assistant_record["content"]:
                    fallback_partial = "".join(accumulated).strip()
                    if fallback_partial:
                        assistant_record["content"] = fallback_partial
                    else:
                        assistant_record["ollama_available"] = False
                        assistant_record["error_banner"] = "Stream ended without a response from the backend."
                        assistant_record["content"] = assistant_record["error_banner"]
                        st.error(assistant_record["error_banner"])

            except BackendAPIError as exc:
                status_slot.empty()
                err_txt = str(exc)
                assistant_record["ollama_available"] = False
                assistant_record["error_banner"] = err_txt
                assistant_record["content"] = (
                    "Could not complete streaming request. Please verify the FastAPI backend "
                    "and Ollama server are running, then try again."
                )
                st.error(err_txt)
            finally:
                st.session_state.chat_messages.append(assistant_record)
                st.session_state.is_generating = False
                st.session_state.pending_prompt = None
                st.rerun()
