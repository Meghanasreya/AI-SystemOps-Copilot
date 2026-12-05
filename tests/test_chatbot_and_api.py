"""Integration tests for SystemOpsChatbot, streaming, and FastAPI endpoints."""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

import backend.main as backend_main
from backend.chatbot import SystemOpsChatbot
from backend.rag_engine import RAGEngine
from tests.test_rag_engine import DeterministicHashEmbeddings
from utils.config import Settings


def test_chatbot_validation_and_offline_fallback(tmp_path: Path) -> None:
    settings = Settings(
        ollama_base_url="http://127.0.0.1:59999",
        faiss_index_dir=tmp_path / "faiss_chat_idx",
    )
    rag = RAGEngine(settings=settings, embeddings=DeterministicHashEmbeddings())
    bot = SystemOpsChatbot(settings=settings, rag_engine=rag)

    with pytest.raises(ValueError, match="empty"):
        bot.chat("   ")

    res = bot.chat("Why is my network slow?")
    assert res["ollama_available"] is False
    assert "Fallback Mode" in res["answer"]
    assert "srv-edge-gw-01" in res["answer"]
    assert len(res["source_documents"]) >= 1


def test_chatbot_filters_relevant_context(tmp_path: Path) -> None:
    settings = Settings(faiss_index_dir=tmp_path / "faiss_ctx_filter")
    rag = RAGEngine(settings=settings, embeddings=DeterministicHashEmbeddings())
    bot = SystemOpsChatbot(settings=settings, rag_engine=rag)

    ctx = bot._gather_context("Why is my network slow?", rag_top_k=2)
    # Healthy nodes omitted in compact telemetry; unhealthy nodes kept
    assert "srv-edge-gw-01" in ctx["network_context"]
    assert "srv-web-jp-01" not in ctx["network_context"]
    assert len(ctx["rag"]["documents"]) == 2
    assert "[LOGS] No specific log error query detected." not in ctx["log_context"]  # "slow" enables log summary


def test_chatbot_mocked_ollama_response_and_streaming(tmp_path: Path) -> None:
    settings = Settings(faiss_index_dir=tmp_path / "faiss_chat_mock")
    rag = RAGEngine(settings=settings, embeddings=DeterministicHashEmbeddings())
    bot = SystemOpsChatbot(settings=settings, rag_engine=rag)

    fake_ai_msg = SimpleNamespace(
        content="Observed Evidence: srv-cache-jp-01 is offline. Recommended Step: inspect OOM logs."
    )
    with patch("backend.chatbot.ChatOllama.invoke", return_value=fake_ai_msg):
        res = bot.chat("Which server is offline?")

    assert res["ollama_available"] is True
    assert "srv-cache-jp-01" in res["answer"]
    assert len(res["source_documents"]) >= 1

    fake_chunks = [
        SimpleNamespace(content="Observed Evidence: "),
        SimpleNamespace(content="srv-cache-jp-01 is offline."),
    ]
    with patch("backend.chatbot.ChatOllama.stream", return_value=iter(fake_chunks)):
        events = list(bot.stream_chat("Which server is offline?"))

    assert events[0]["type"] == "metadata"
    tokens = "".join(e["content"] for e in events if e["type"] == "token")
    assert "srv-cache-jp-01 is offline." in tokens
    assert events[-1]["type"] == "done"


def test_fastapi_endpoints_and_stream_with_testclient(tmp_path: Path) -> None:
    test_settings = Settings(
        ollama_base_url="http://127.0.0.1:59999",
        faiss_index_dir=tmp_path / "api_faiss_idx",
    )
    test_rag = RAGEngine(settings=test_settings, embeddings=DeterministicHashEmbeddings())
    backend_main.rag_engine = test_rag
    backend_main.chatbot.rag_engine = test_rag
    backend_main.chatbot.settings = test_settings

    client = TestClient(backend_main.app)

    assert client.get("/health").status_code == 200
    assert client.get("/api/network/overview").json()["summary"]["total_servers"] == 7
    assert client.get("/api/security/alerts").json()["summary"]["total_alerts"] >= 4
    assert client.get("/api/logs/default").json()["statistics"]["total_lines"] == 18
    assert client.get("/api/rag/documents").json()["count"] >= 5

    rag_res = client.post("/api/rag/search", json={"query": "PostgreSQL connection pool", "top_k": 2})
    assert rag_res.status_code == 200
    assert len(rag_res.json()["documents"]) == 2

    upload_res = client.post(
        "/api/logs/analyze",
        files={"file": ("test.log", b"2026-12-03T10:00:00Z ERROR api-01: password=secret123 failed\n")},
        data={"explain": "false"},
    )
    assert upload_res.status_code == 200
    assert upload_res.json()["analysis"]["statistics"]["redacted_lines"] == 1

    inc_res = client.post(
        "/api/incidents/generate",
        json={"scenario_key": "server_outage", "use_ai_enrichment": False},
    )
    assert inc_res.status_code == 200
    assert inc_res.json()["report"]["severity"] == "critical"

    # Streaming endpoint graceful offline fallback check
    with client.stream("POST", "/api/chat/stream", json={"message": "Why is my network slow?", "history": []}) as resp:
        assert resp.status_code == 200
        stream_events = [json.loads(line) for line in resp.iter_lines() if line.strip()]
    assert stream_events[0]["type"] == "metadata"
    assert stream_events[-1]["type"] == "error"
    assert "Fallback Mode" in stream_events[-1]["fallback"]
