"""Unit tests for the FAISS RAGEngine."""

from __future__ import annotations

import hashlib
import math
from pathlib import Path

import pytest
from langchain_core.embeddings import Embeddings

from backend.rag_engine import RAGEngine
from utils.config import Settings


class DeterministicHashEmbeddings(Embeddings):
    """Lightweight deterministic embeddings for offline unit testing of FAISS."""

    def __init__(self, dim: int = 64) -> None:
        self.dim = dim

    def _embed(self, text: str) -> list[float]:
        vec = [0.0] * self.dim
        for token in text.lower().split():
            digest = hashlib.sha256(token.encode("utf-8")).digest()
            idx = int.from_bytes(digest[:2], "big") % self.dim
            vec[idx] += 1.0
        norm = math.sqrt(sum(v * v for v in vec)) or 1.0
        return [v / norm for v in vec]

    def embed_documents(self, texts: list[str]) -> list[list[float]]:
        return [self._embed(t) for t in texts]

    def embed_query(self, text: str) -> list[float]:
        return self._embed(text)


def test_rag_engine_builds_index_and_retrieves_relevant_docs(tmp_path: Path) -> None:
    settings = Settings(faiss_index_dir=tmp_path / "faiss_test_index")
    engine = RAGEngine(settings=settings, embeddings=DeterministicHashEmbeddings())

    chunk_count = engine.build_index(persist=True)
    assert chunk_count >= 5
    assert (tmp_path / "faiss_test_index" / "index.faiss").exists()

    # Reload from disk into a fresh instance
    reloaded = RAGEngine(settings=settings, embeddings=DeterministicHashEmbeddings())
    res = reloaded.retrieve("DNS NXDOMAIN latency packet loss traceroute", top_k=3)
    assert len(res["documents"]) == 3
    sources = [d["source"] for d in res["documents"]]
    assert "networking.md" in sources


def test_rag_list_documents_and_empty_query_validation(tmp_path: Path) -> None:
    settings = Settings(faiss_index_dir=tmp_path / "faiss_test_index")
    engine = RAGEngine(settings=settings, embeddings=DeterministicHashEmbeddings())

    docs = engine.list_documents()
    filenames = {d["filename"] for d in docs}
    assert {
        "networking.md",
        "linux.md",
        "security.md",
        "server_troubleshooting.md",
        "incident_response.md",
    }.issubset(filenames)

    with pytest.raises(ValueError, match="empty"):
        engine.retrieve("   ")
