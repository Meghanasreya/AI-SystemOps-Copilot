# AI SystemOps Copilot

### AI-Powered IT Infrastructure Monitoring and Incident Response Assistant

**AI SystemOps Copilot** is a local-first, full-stack IT operations platform that integrates **Artificial Intelligence (Ollama + Qwen 2.5 3B + LangChain + FAISS RAG)**, **Networking Telemetry**, **Data Engineering (Pandas + Plotly)**, and **Defensive Security Analysis** into one unified application.

> **Simulation vs. Real Implementation Disclosure:**
> - **Simulated Data:** The server inventory (`data/servers.json`), time-series network metrics (`data/network_metrics.csv`), authentication logs (`data/security_logs.csv`), and default system logs (`data/system_logs.log`) are realistic synthetic datasets representing a multi-region infrastructure (`Tokyo-DC1` and `Osaka-DC2`).
> - **Implemented Functionality:** Every module—FastAPI REST & NDJSON streaming endpoints, Pandas data cleaning, deterministic health/security rule engines, log parsing & secret redaction, FAISS semantic vector retrieval with local HuggingFace embeddings, Ollama LLM streaming orchestration with graceful offline fallback, Plotly visualizations, incident report Markdown/JSON generation, and automated `pytest` tests—is genuinely implemented and executable locally.

---

## 1. Problem Statement & Objectives

Modern IT infrastructure engineers must correlate signals across multiple isolated tools: server metrics, network latency monitors, security authentication logs, raw application logs, and scattered troubleshooting runbooks. During an outage, manually connecting these signals increases Mean Time to Detect (MTTD) and Mean Time to Resolve (MTTR).

**Objectives:**
1. Integrate **AI, Networking, Data Engineering, and Security** into one cohesive, read-only SystemOps platform.
2. Ground LLM troubleshooting responses in **query-filtered observed telemetry** and **FAISS RAG runbooks**, clearly distinguishing facts from AI hypotheses.
3. Run **100% locally and free** on a student laptop using **Ollama (`qwen2.5:3b` or `qwen2.5:1.5b`)** with token streaming and zero paid APIs.
4. Provide deterministic security detection, secret redaction on untrusted uploaded logs, and downloadable incident reports.

---

## 2. Core Features

1. **Streaming AI IT Support Copilot (`frontend/chat.py`, `backend/chatbot.py`)**
   - Streams incremental tokens live from Ollama via FastAPI `POST /api/chat/stream` (`application/x-ndjson`).
   - Filters telemetry by query intent (`_select_relevant_domains`) and retrieves top-2 relevant FAISS runbook chunks to minimize prompt latency.
   - Prevents duplicate submissions with Streamlit `session_state` locking (`is_generating` disables repeated prompts/buttons until generation completes).
   - Separates **Observed Evidence** from **AI-Assessed Hypotheses**, cites source documents, acknowledges uncertainty when evidence is insufficient, and falls back gracefully if Ollama is offline.
2. **Network & Infrastructure Monitoring (`backend/network_monitor.py`, `frontend/network.py`)**
   - Tracks server availability, round-trip latency (ms), packet loss (%), CPU, memory, and connectivity state.
   - Deterministically classifies servers into `healthy`, `warning`, and `critical` states.
3. **Security Integration Center (`backend/security_analyzer.py`, `frontend/security.py`)**
   - Uses deterministic Python rules to detect brute-force login bursts, repeated authentication failures, unusual off-hours external logins, and unauthorized `sudo` escalation attempts.
   - Classifies alerts into `low`, `medium`, `high`, and `critical` severity; uses the LLM strictly for defensive explanations.
4. **System Log Analyzer (`backend/log_analyzer.py`, `frontend/logs.py`)**
   - Parses uploaded `.txt`, `.log`, and `.csv` files (plus default `system_logs.log`).
   - Extracts timestamps and severity levels, counts recurring errors, treats logs as untrusted data, and automatically redacts credentials, JWTs, API keys, and private keys.
5. **RAG Knowledge Base (`backend/rag_engine.py`, `frontend/knowledge_base.py`)**
   - Indexes 5 Markdown runbooks covering networking/DNS, Linux CPU/memory/OOM, security incident response, HTTP error codes, and server troubleshooting using LangChain, FAISS, and `sentence-transformers/all-MiniLM-L6-v2` (preloaded on FastAPI startup using local cache first).
6. **Incident Report Generator (`backend/incident_manager.py`, `frontend/reports.py`)**
   - Combines observed evidence, root-cause hypotheses, troubleshooting steps, and escalation guidance into downloadable `.md` and `.json` reports.
7. **Dark-Themed Infrastructure Dashboard (`app.py`, `frontend/dashboard.py`)**
   - Dark navy UI with blue, cyan, and green accents showing live AI engine/model status, KPI cards, Plotly CPU/memory charts, server health matrix, recent logs, and active alerts.

---

## 3. Screenshots

### AI Copilot (Live `qwen2.5:3b` Streaming & Knowledge Base Citations)
![AI Copilot Live](assets/screenshots/ai_copilot_live.png)

### AI Copilot (Retrieved FAISS Sources & Elapsed Timing)
![AI Copilot Sources](assets/screenshots/ai_copilot_sources.png)

### Sidebar Navigation & About Project
![About Project](assets/screenshots/about_project.png)

> *Note: Additional page captures (`Overview Dashboard`, `Network Monitor`, `Security Center`, `Log Analyzer`, `Knowledge Base`, `Incident Reports`) can be added directly into `assets/screenshots/` from a live session.*

---

## 4. Technology Stack

| Layer | Technology |
| :--- | :--- |
| **Frontend UI** | Streamlit, Plotly, Custom Dark CSS |
| **Backend API** | FastAPI, Uvicorn, Pydantic, NDJSON StreamingResponse |
| **AI & RAG** | Ollama (`qwen2.5:3b` / `qwen2.5:1.5b`), LangChain, FAISS, HuggingFace Local Embeddings (`all-MiniLM-L6-v2`) |
| **Data Processing** | Pandas, Regex, JSON, CSV |
| **Testing** | Pytest (`15` unit & integration tests), FastAPI `TestClient` |
| **Language & Config** | Python 3.11+ (tested on 3.13.13), `python-dotenv`, PowerShell (`start.ps1`) |

---

## 5. System Architecture

```mermaid
flowchart TB
    User["Engineer / Interviewer (Browser)"] --> UI["Streamlit Frontend (app.py & frontend/*)"]
    UI -->|HTTP REST + NDJSON Stream| API["FastAPI Backend (backend/main.py)"]

    subgraph Startup["FastAPI Lifespan Preload"]
        PRELOAD["Preload FAISS Index & Local Embeddings"]
    end
    API --> PRELOAD

    subgraph CoreModules["Core System Integration Modules"]
        NM["NetworkMonitor (Pandas + JSON/CSV)"]
        SA["SecurityAnalyzer (Deterministic Rules + Pandas)"]
        LA["LogAnalyzer (TXT/LOG/CSV Parser + Redaction)"]
        RAG["RAGEngine (LangChain + FAISS + Local Cache)"]
        BOT["SystemOpsChatbot (Query-Filtered Context + Ollama Stream)"]
        INC["IncidentManager (Markdown & JSON Reports)"]
    end

    API --> NM
    API --> SA
    API --> LA
    API --> RAG
    API --> BOT
    API --> INC

    BOT --> NM
    BOT --> SA
    BOT --> LA
    BOT --> RAG
    BOT -->|Local HTTP :11434| OLLAMA["Ollama Server (qwen2.5:3b / 1.5b)"]

    NM --> DATA["data/ (servers.json, network_metrics.csv)"]
    SA --> SECDATA["data/security_logs.csv"]
    LA --> LOGDATA["data/system_logs.log & User Uploads"]
    RAG --> KB["knowledge_base/*.md & vectorstore/faiss_index"]
```

---

## 6. Data Flow Diagram

```mermaid
sequenceDiagram
    participant U as User (Streamlit UI)
    participant F as FastAPI (/api/chat/stream)
    participant M as Monitors & Analyzers
    participant R as Preloaded FAISS RAG
    participant O as Ollama (qwen2.5:3b)

    U->>U: Lock UI inputs (is_generating=True)
    U->>F: POST /api/chat/stream (query + last 4 turns)
    F->>M: Retrieve query-relevant telemetry, alerts, sanitized logs
    F->>R: Similarity search (top_k=2)
    F-->>U: Stream metadata + source_documents (NDJSON)
    F->>O: Stream prompt (num_ctx=2048, num_predict=550)
    alt Ollama Online
        O-->>F: Incremental tokens
        F-->>U: Stream token events live
        F-->>U: Stream done + elapsed_seconds
    else Ollama Offline / Error
        F-->>U: Stream error + deterministic fallback evidence
    end
    U->>U: Unlock UI inputs (is_generating=False)
```

---

## 7. Performance Benchmarks (Observed Locally)

Measured on a student laptop running CPU-only inference (`Intel Core Ultra 5 125H`, `15.43 GB` RAM, `Intel Arc` integrated graphics, Ollama `qwen2.5:3b` `Q4_K_M`, `size_vram: 0`):

| Metric | Before Optimization | After Optimization |
| :--- | :--- | :--- |
| **RAG + Metadata Retrieval (`META_AT`)** | `61.65s` (Hub check + lazy torch load) | **`0.56s`** (FastAPI lifespan preload + `local_files_only`) |
| **Time to First Token (`FIRST_TOKEN_AT`)** | `84.67s` | **`4.93s`** |
| **Full Stream (`"Why is my network slow?"`)** | `127.87s` (blocking) | **`34.59s`** (`1466` chars streamed live) |
| **Follow-Up Query (`"Which server is offline?"`)** | — | **`13.20s`** total (`11.43s` Ollama stream) |
| **Raw `qwen2.5:3b` Generation Throughput** | — | **`13.2–15.0 tok/s`** warm/cold on short prompt |

---

## 8. Folder Structure

```text
AI-SystemOps-Copilot/
├── app.py                        # Streamlit entry point & dark-theme navigation
├── start.ps1                     # One-command Windows PowerShell launcher
├── backend/
│   ├── __init__.py
│   ├── main.py                   # FastAPI REST + streaming endpoints & lifespan preload
│   ├── chatbot.py                # Query-filtered context + Ollama streaming orchestrator
│   ├── network_monitor.py        # Server & network telemetry monitor
│   ├── security_analyzer.py      # Deterministic security rule detection
│   ├── log_analyzer.py           # TXT/LOG/CSV parser + secret redaction
│   ├── rag_engine.py             # LangChain + FAISS + local embeddings
│   └── incident_manager.py       # Markdown & JSON incident report generator
├── frontend/
│   ├── __init__.py
│   ├── api_client.py             # HTTP & NDJSON streaming client calling FastAPI
│   ├── dashboard.py              # Overview Dashboard + live AI engine status card
│   ├── chat.py                   # Streaming AI Copilot + submission lock
│   ├── network.py                # Network Monitor page
│   ├── security.py               # Security Center page
│   ├── logs.py                   # Log Analyzer page
│   ├── knowledge_base.py         # Knowledge Base & FAISS search page
│   ├── reports.py                # Incident Reports page
│   └── about.py                  # About Project page
├── data/
│   ├── network_metrics.csv
│   ├── security_logs.csv
│   ├── servers.json
│   └── system_logs.log
├── knowledge_base/
│   ├── incident_response.md
│   ├── linux.md
│   ├── networking.md
│   ├── security.md
│   └── server_troubleshooting.md
├── utils/
│   ├── __init__.py
│   ├── config.py                 # Environment-driven Settings dataclass
│   └── helpers.py                # Secret redaction, sanitization, validation
├── tests/                        # Pytest unit and FastAPI integration tests
├── assets/
│   ├── screenshots/              # Verified UI screenshots
│   └── styles.css                # Dark navy enterprise UI styling
├── .env.example
├── .gitignore
├── pytest.ini
├── requirements.txt
├── INTERVIEW_PREP.md
├── LICENSE
└── README.md
```

---

## 9. Installation & Setup (Windows 11 + VS Code)

### Step 1: Clone & Install Python Dependencies
```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
Copy-Item .env.example .env
```
*(If PowerShell blocks activation scripts, run `Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass` first.)*

### Step 2: Install & Pull Ollama Model
Download Ollama from [https://ollama.com/download](https://ollama.com/download), then pull the default model:
```powershell
ollama pull qwen2.5:3b
# Low-RAM (4-8 GB) laptop alternative:
# ollama pull qwen2.5:1.5b
```

---

## 10. Running the Application

### Option A: One-Command Launcher (`start.ps1`)
```powershell
.\start.ps1
```
This automatically checks `.venv` and `.env`, ensures Ollama is started, launches FastAPI on `http://127.0.0.1:8000`, and opens Streamlit at `http://localhost:8501`.

### Option B: Manual Two-Terminal Launch
**Terminal 1 — FastAPI Backend:**
```powershell
.\.venv\Scripts\Activate.ps1
uvicorn backend.main:app --reload --host 127.0.0.1 --port 8000
```
**Terminal 2 — Streamlit Frontend:**
```powershell
.\.venv\Scripts\Activate.ps1
streamlit run app.py --server.port 8501
```

---

## 11. API Endpoint Documentation

| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `GET` | `/health` | Backend & local Ollama connectivity check |
| `GET` | `/api/network/overview` | Server inventory, health states, and time-series metrics |
| `GET` | `/api/security/alerts` | Deterministic security alerts & severity summary |
| `POST` | `/api/security/explain` | AI explanation & defensive steps for active security alerts |
| `GET` | `/api/logs/default` | Parse and summarize default `data/system_logs.log` |
| `POST` | `/api/logs/analyze` | Upload & analyze `.txt`, `.log`, or `.csv` file with secret redaction |
| `GET` | `/api/rag/documents` | List indexed Markdown knowledge base documents |
| `POST` | `/api/rag/search` | Semantic vector search over FAISS knowledge base |
| `POST` | `/api/rag/rebuild` | Rebuild FAISS index from `knowledge_base/*.md` |
| `POST` | `/api/chat` | Synchronous AI Copilot chat endpoint |
| `POST` | `/api/chat/stream` | Streaming NDJSON AI Copilot endpoint (`metadata`, `token`, `done`, `error`) |
| `GET` | `/api/incidents/presets` | List 5 pre-configured incident scenarios |
| `POST` | `/api/incidents/generate` | Generate structured incident report (JSON + Markdown) |

---

## 12. Testing Instructions

Run the complete test suite with `pytest`:
```powershell
.\.venv\Scripts\python.exe -m pytest -v
```
*(15 automated tests covering `NetworkMonitor`, `SecurityAnalyzer`, `LogAnalyzer`, `RAGEngine`, `IncidentManager`, `SystemOpsChatbot` streaming/fallback, and FastAPI `TestClient` routes.)*

---

## 13. Security Review & Limitations

### Security Controls Verified
- **Read-Only Operations:** No automated firewall modifications, process kills, or remote host changes.
- **Deterministic Security Rules:** Alerts are generated by explicit Python rules in `backend/security_analyzer.py`, never LLM guesses.
- **Untrusted Log Sanitization:** Uploaded logs enforce extension (`.txt`, `.log`, `.csv`) and size (`<= 5 MB`) limits, strip control characters, redact passwords/Bearer tokens/JWTs/API keys/private keys (`utils/helpers.py`), and wrap log data inside `<untrusted_logs>` tags.
- **No Hardcoded Secrets:** Configuration is loaded from `.env`; `.gitignore` excludes `.env`, `.venv/`, `vectorstore/`, model weights, and caches.
- **Local-Only Surface:** Backend binds to `127.0.0.1:8000` with CORS restricted to `localhost:8501` / `127.0.0.1:8501`. `FAISS.load_local(..., allow_dangerous_deserialization=True)` is used strictly on the locally generated `vectorstore/faiss_index/` directory, never on user-uploaded pickle files.

### Current Limitations
- Uses simulated CSV/JSON telemetry rather than live Prometheus, SNMP, or syslog exporters.
- Runs `qwen2.5:3b` on CPU when no discrete GPU is present (`~13–15 tok/s`, ~13–35s per streaming response).
- Single-node local FAISS index without database persistence for historical incident tickets or user authentication.
- `st.markdown(..., unsafe_allow_html=True)` is used to style cards built from local synthetic `data/` files; if connected to untrusted external telemetry feeds in production, HTML-escape fields before rendering.
