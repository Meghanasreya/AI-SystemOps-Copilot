"""FastAPI backend entry point for AI SystemOps Copilot.

Exposes read-only REST endpoints for infrastructure monitoring, security analysis,
system log parsing, FAISS RAG search, Ollama AI Copilot chat, and incident reports.
"""

from __future__ import annotations

import json
from contextlib import asynccontextmanager
from typing import Any

from fastapi import FastAPI, File, Form, HTTPException, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field

from backend.chatbot import SystemOpsChatbot
from backend.incident_manager import SCENARIO_PRESETS, IncidentManager
from backend.log_analyzer import LogAnalyzer
from backend.network_monitor import NetworkMonitor
from backend.rag_engine import RAGEngine
from backend.security_analyzer import SecurityAnalyzer
from utils.config import get_settings

settings = get_settings()

network_monitor = NetworkMonitor(settings)
security_analyzer = SecurityAnalyzer(settings)
log_analyzer = LogAnalyzer(settings)
rag_engine = RAGEngine(settings)
chatbot = SystemOpsChatbot(
    settings=settings,
    network_monitor=network_monitor,
    security_analyzer=security_analyzer,
    log_analyzer=log_analyzer,
    rag_engine=rag_engine,
)
incident_manager = IncidentManager(
    settings=settings,
    network_monitor=network_monitor,
    security_analyzer=security_analyzer,
    log_analyzer=log_analyzer,
    chatbot=chatbot,
)


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Warm up the local FAISS RAG index on backend startup so chat queries stay fast."""
    try:
        rag_engine.ensure_index_loaded()
    except Exception:
        pass
    yield


app = FastAPI(
    title="AI SystemOps Copilot API",
    description="Backend API for IT Infrastructure Monitoring, Security Analysis, RAG, and Incident Response.",
    version="1.0.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:8501", "http://127.0.0.1:8501"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


class ChatTurn(BaseModel):
    role: str = Field(..., pattern="^(user|assistant)$")
    content: str = Field(..., min_length=1, max_length=8000)


class ChatRequest(BaseModel):
    message: str = Field(..., min_length=1, max_length=2000)
    history: list[ChatTurn] = Field(default_factory=list)
    model: str | None = Field(default=None, max_length=100)
    extra_log_summary: str | None = Field(default=None, max_length=6000)


class RagSearchRequest(BaseModel):
    query: str = Field(..., min_length=1, max_length=1000)
    top_k: int = Field(default=4, ge=1, le=10)


class IncidentRequest(BaseModel):
    scenario_key: str = Field(default="server_outage", max_length=64)
    custom_title: str | None = Field(default=None, max_length=200)
    custom_affected_system: str | None = Field(default=None, max_length=200)
    custom_severity: str | None = Field(default=None, max_length=20)
    custom_status: str | None = Field(default=None, max_length=32)
    custom_description: str | None = Field(default=None, max_length=2000)
    use_ai_enrichment: bool = True


@app.get("/health")
def health_check(model: str | None = None) -> dict[str, Any]:
    """Return backend service health and local Ollama connectivity status."""
    ollama_status = chatbot.check_ollama_status(model_override=model)
    return {
        "status": "ok",
        "service": "AI SystemOps Copilot Backend",
        "ollama": ollama_status,
    }


@app.get("/api/network/overview")
def get_network_overview() -> dict[str, Any]:
    """Return simulated server inventory, health classifications, and time-series metrics."""
    try:
        return network_monitor.get_overview()
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@app.get("/api/security/alerts")
def get_security_alerts() -> dict[str, Any]:
    """Return deterministic security rule alerts and event summary."""
    try:
        return security_analyzer.analyze_default_logs()
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@app.post("/api/security/explain")
def explain_security_alerts(model: str | None = None) -> dict[str, Any]:
    """Generate AI explanations and defensive recommendations for current security alerts."""
    return chatbot.explain_security_alerts(model_override=model)


@app.get("/api/logs/default")
def get_default_logs() -> dict[str, Any]:
    """Analyze and return statistics for the default sample system_logs.log."""
    try:
        return log_analyzer.analyze_default_logs()
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@app.post("/api/logs/analyze")
async def analyze_uploaded_log(
    file: UploadFile = File(...),
    explain: bool = Form(True),
    model: str | None = Form(None),
) -> dict[str, Any]:
    """Parse an uploaded TXT, LOG, or CSV file, redact secrets, and optionally run AI analysis."""
    try:
        content_bytes = await file.read()
        analysis = log_analyzer.analyze_uploaded_bytes(
            content_bytes=content_bytes,
            filename=file.filename or "uploaded.log",
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    ai_explanation = (
        chatbot.explain_log_analysis(analysis, model_override=model) if explain else None
    )
    return {
        "analysis": analysis,
        "ai_explanation": ai_explanation,
    }


@app.get("/api/rag/documents")
def list_knowledge_documents() -> dict[str, Any]:
    """List local knowledge base Markdown documents."""
    docs = rag_engine.list_documents()
    return {"count": len(docs), "documents": docs}


@app.post("/api/rag/search")
def search_knowledge_base(payload: RagSearchRequest) -> dict[str, Any]:
    """Retrieve matching runbook chunks from FAISS vector store."""
    try:
        return rag_engine.retrieve(payload.query, top_k=payload.top_k)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/rag/rebuild")
def rebuild_knowledge_index() -> dict[str, Any]:
    """Rebuild the local FAISS index from knowledge_base/*.md files."""
    chunk_count = rag_engine.build_index(persist=True)
    return {"status": "rebuilt", "chunk_count": chunk_count}


@app.post("/api/chat")
def chat_endpoint(payload: ChatRequest) -> dict[str, Any]:
    """Answer an infrastructure/security question using telemetry, RAG, and Ollama."""
    try:
        history_dicts = [turn.model_dump() for turn in payload.history]
        return chatbot.chat(
            message=payload.message,
            history=history_dicts,
            model_override=payload.model,
            extra_log_summary=payload.extra_log_summary,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/chat/stream")
def chat_stream_endpoint(payload: ChatRequest) -> StreamingResponse:
    """Stream AI Copilot response tokens and metadata as NDJSON."""
    history_dicts = [turn.model_dump() for turn in payload.history]

    def _event_generator():
        try:
            for event in chatbot.stream_chat(
                message=payload.message,
                history=history_dicts,
                model_override=payload.model,
                extra_log_summary=payload.extra_log_summary,
            ):
                yield json.dumps(event) + "\n"
        except ValueError as exc:
            yield json.dumps({"type": "error", "ollama_available": False, "error": str(exc)}) + "\n"

    return StreamingResponse(_event_generator(), media_type="application/x-ndjson")


@app.get("/api/incidents/presets")
def get_incident_presets() -> dict[str, Any]:
    """List pre-configured demonstration incident scenarios."""
    return {"presets": SCENARIO_PRESETS}


@app.post("/api/incidents/generate")
def generate_incident_report(payload: IncidentRequest) -> dict[str, Any]:
    """Generate a structured incident report along with Markdown and JSON renderings."""
    report = incident_manager.generate_report(
        scenario_key=payload.scenario_key,
        custom_title=payload.custom_title,
        custom_affected_system=payload.custom_affected_system,
        custom_severity=payload.custom_severity,
        custom_status=payload.custom_status,
        custom_description=payload.custom_description,
        use_ai_enrichment=payload.use_ai_enrichment,
    )
    return {
        "report": report,
        "markdown": incident_manager.to_markdown(report),
        "json": incident_manager.to_json(report),
    }
