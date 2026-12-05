"""HTTP client helper connecting the Streamlit UI to the FastAPI backend."""

from __future__ import annotations

import json
from collections.abc import Iterator
from typing import Any

import httpx

from utils.config import get_settings


class BackendAPIError(RuntimeError):
    """Raised when the FastAPI backend returns an error or is unreachable."""


class BackendClient:
    """Thin wrapper over FastAPI REST and streaming endpoints."""

    def __init__(self, base_url: str | None = None, read_timeout: float = 180.0) -> None:
        settings = get_settings()
        self.base_url = (base_url or settings.backend_url).rstrip("/")
        self.timeout = httpx.Timeout(
            connect=5.0,
            read=read_timeout,
            write=30.0,
            pool=10.0,
        )

    def _request(self, method: str, path: str, **kwargs: Any) -> dict[str, Any]:
        url = f"{self.base_url}{path}"
        try:
            with httpx.Client(timeout=self.timeout) as client:
                resp = client.request(method, url, **kwargs)
            if resp.status_code >= 400:
                try:
                    detail = resp.json().get("detail", resp.text)
                except Exception:
                    detail = resp.text
                raise BackendAPIError(f"API error ({resp.status_code}): {detail}")
            return resp.json()
        except httpx.TimeoutException as exc:
            raise BackendAPIError(
                f"Request to {path} timed out ({exc}). If Ollama is loading on CPU, retry or switch to qwen2.5:1.5b."
            ) from exc
        except httpx.RequestError as exc:
            raise BackendAPIError(
                f"Cannot connect to FastAPI backend at {self.base_url}. "
                f"Start it with: uvicorn backend.main:app --reload ({exc})"
            ) from exc

    def health(self, model: str | None = None) -> dict[str, Any]:
        params = {"model": model} if model else None
        return self._request("GET", "/health", params=params)

    def get_network_overview(self) -> dict[str, Any]:
        return self._request("GET", "/api/network/overview")

    def get_security_alerts(self) -> dict[str, Any]:
        return self._request("GET", "/api/security/alerts")

    def explain_security_alerts(self, model: str | None = None) -> dict[str, Any]:
        params = {"model": model} if model else None
        return self._request("POST", "/api/security/explain", params=params)

    def get_default_logs(self) -> dict[str, Any]:
        return self._request("GET", "/api/logs/default")

    def analyze_uploaded_log(
        self,
        filename: str,
        file_bytes: bytes,
        explain: bool = True,
        model: str | None = None,
    ) -> dict[str, Any]:
        files = {"file": (filename, file_bytes)}
        data: dict[str, Any] = {"explain": str(explain).lower()}
        if model:
            data["model"] = model
        return self._request("POST", "/api/logs/analyze", files=files, data=data)

    def list_rag_documents(self) -> dict[str, Any]:
        return self._request("GET", "/api/rag/documents")

    def search_rag(self, query: str, top_k: int = 4) -> dict[str, Any]:
        return self._request("POST", "/api/rag/search", json={"query": query, "top_k": top_k})

    def rebuild_rag_index(self) -> dict[str, Any]:
        return self._request("POST", "/api/rag/rebuild")

    def chat(
        self,
        message: str,
        history: list[dict[str, str]],
        model: str | None = None,
        extra_log_summary: str | None = None,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "message": message,
            "history": history,
            "model": model,
            "extra_log_summary": extra_log_summary,
        }
        return self._request("POST", "/api/chat", json=payload)

    def stream_chat(
        self,
        message: str,
        history: list[dict[str, str]],
        model: str | None = None,
        extra_log_summary: str | None = None,
    ) -> Iterator[dict[str, Any]]:
        """Stream NDJSON chat events from FastAPI `/api/chat/stream`."""
        url = f"{self.base_url}/api/chat/stream"
        payload: dict[str, Any] = {
            "message": message,
            "history": history,
            "model": model,
            "extra_log_summary": extra_log_summary,
        }
        try:
            with httpx.Client(timeout=self.timeout) as client:
                with client.stream("POST", url, json=payload) as resp:
                    if resp.status_code >= 400:
                        body = resp.read().decode("utf-8", errors="replace")
                        raise BackendAPIError(f"Streaming API error ({resp.status_code}): {body}")
                    for raw_line in resp.iter_lines():
                        if raw_line.strip():
                            yield json.loads(raw_line)
        except httpx.TimeoutException as exc:
            raise BackendAPIError(
                f"Chat stream timed out waiting for Ollama ({exc}). "
                f"Check `ollama ps` or try `qwen2.5:1.5b` on low-RAM systems."
            ) from exc
        except httpx.RequestError as exc:
            raise BackendAPIError(
                f"Cannot connect to FastAPI backend at {self.base_url}: {exc}"
            ) from exc

    def get_incident_presets(self) -> dict[str, Any]:
        return self._request("GET", "/api/incidents/presets")

    def generate_incident(self, payload: dict[str, Any]) -> dict[str, Any]:
        return self._request("POST", "/api/incidents/generate", json=payload)
