"""Centralized configuration loader for AI SystemOps Copilot.

Reads settings from environment variables and `.env` without hardcoding secrets.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

from dotenv import load_dotenv

PROJECT_ROOT = Path(__file__).resolve().parent.parent
load_dotenv(PROJECT_ROOT / ".env")


def _get_int(name: str, default: int) -> int:
    raw = os.getenv(name)
    if raw is None or raw.strip() == "":
        return default
    try:
        return int(raw)
    except ValueError:
        return default


def _get_float(name: str, default: float) -> float:
    raw = os.getenv(name)
    if raw is None or raw.strip() == "":
        return default
    try:
        return float(raw)
    except ValueError:
        return default


@dataclass(frozen=True)
class Settings:
    """Application settings resolved from environment variables."""

    project_root: Path = PROJECT_ROOT
    data_dir: Path = PROJECT_ROOT / "data"
    knowledge_base_dir: Path = PROJECT_ROOT / "knowledge_base"
    assets_dir: Path = PROJECT_ROOT / "assets"

    # Ollama LLM
    ollama_base_url: str = os.getenv("OLLAMA_BASE_URL", "http://localhost:11434").rstrip("/")
    ollama_model: str = os.getenv("OLLAMA_MODEL", "qwen2.5:3b")
    ollama_timeout_seconds: int = _get_int("OLLAMA_TIMEOUT_SECONDS", 60)

    # FastAPI Backend
    backend_host: str = os.getenv("BACKEND_HOST", "127.0.0.1")
    backend_port: int = _get_int("BACKEND_PORT", 8000)
    backend_url: str = os.getenv("BACKEND_URL", "http://127.0.0.1:8000").rstrip("/")

    # RAG & Vector Search
    embedding_model_name: str = os.getenv(
        "EMBEDDING_MODEL_NAME", "sentence-transformers/all-MiniLM-L6-v2"
    )
    rag_top_k: int = _get_int("RAG_TOP_K", 4)
    rag_chunk_size: int = _get_int("RAG_CHUNK_SIZE", 500)
    rag_chunk_overlap: int = _get_int("RAG_CHUNK_OVERLAP", 80)
    faiss_index_dir: Path = PROJECT_ROOT / os.getenv(
        "FAISS_INDEX_DIR", "vectorstore/faiss_index"
    )

    # Deterministic Monitoring & Security Thresholds
    failed_login_threshold: int = _get_int("FAILED_LOGIN_THRESHOLD", 5)
    brute_force_window_minutes: int = _get_int("BRUTE_FORCE_WINDOW_MINUTES", 10)
    high_cpu_threshold: float = _get_float("HIGH_CPU_THRESHOLD", 85.0)
    high_memory_threshold: float = _get_float("HIGH_MEMORY_THRESHOLD", 85.0)
    high_latency_ms_threshold: float = _get_float("HIGH_LATENCY_MS_THRESHOLD", 120.0)
    packet_loss_threshold: float = _get_float("PACKET_LOSS_THRESHOLD", 2.0)


def get_settings() -> Settings:
    """Return a fresh Settings instance reflecting current environment variables."""
    return Settings(
        ollama_base_url=os.getenv("OLLAMA_BASE_URL", "http://localhost:11434").rstrip("/"),
        ollama_model=os.getenv("OLLAMA_MODEL", "qwen2.5:3b"),
        ollama_timeout_seconds=_get_int("OLLAMA_TIMEOUT_SECONDS", 60),
        backend_host=os.getenv("BACKEND_HOST", "127.0.0.1"),
        backend_port=_get_int("BACKEND_PORT", 8000),
        backend_url=os.getenv("BACKEND_URL", "http://127.0.0.1:8000").rstrip("/"),
        embedding_model_name=os.getenv(
            "EMBEDDING_MODEL_NAME", "sentence-transformers/all-MiniLM-L6-v2"
        ),
        rag_top_k=_get_int("RAG_TOP_K", 4),
        rag_chunk_size=_get_int("RAG_CHUNK_SIZE", 500),
        rag_chunk_overlap=_get_int("RAG_CHUNK_OVERLAP", 80),
        faiss_index_dir=PROJECT_ROOT
        / os.getenv("FAISS_INDEX_DIR", "vectorstore/faiss_index"),
        failed_login_threshold=_get_int("FAILED_LOGIN_THRESHOLD", 5),
        brute_force_window_minutes=_get_int("BRUTE_FORCE_WINDOW_MINUTES", 10),
        high_cpu_threshold=_get_float("HIGH_CPU_THRESHOLD", 85.0),
        high_memory_threshold=_get_float("HIGH_MEMORY_THRESHOLD", 85.0),
        high_latency_ms_threshold=_get_float("HIGH_LATENCY_MS_THRESHOLD", 120.0),
        packet_loss_threshold=_get_float("PACKET_LOSS_THRESHOLD", 2.0),
    )
