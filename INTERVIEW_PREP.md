# Interview Preparation & Demonstration Guide — AI SystemOps Copilot

This guide prepares you for technical interviews targeting **System Engineer / System Integrator** roles in Japan (24 LPA+ tier) across **AI, Networking, Data Engineering, and Security Integration**.

---

## 1. 30-Second Project Introduction

> "I built **AI SystemOps Copilot**, a local-first IT infrastructure monitoring and incident response platform built with Python, FastAPI, Streamlit, Pandas, FAISS RAG, and a local Qwen 2.5 3B model via Ollama. Instead of treating AI as a generic chatbot, I integrated four engineering domains—networking telemetry, data pipelines, deterministic security rules, and Retrieval-Augmented Generation—so the assistant inspects real system evidence, cites technical runbooks, redacts secrets from untrusted logs, and generates structured Markdown and JSON incident reports."

---

## 2. 2-Minute Technical Project Explanation

> "In production IT operations, engineers spend valuable time jumping between server metrics, network latency charts, authentication logs, application logs, and scattered troubleshooting documentation. I designed **AI SystemOps Copilot** to unify those workflows using a modular client-server architecture.
>
> On the **frontend**, a dark-themed **Streamlit** and **Plotly** dashboard displays server health, CPU/memory trends, security alerts, log statistics, and an interactive chat interface. Every request goes through **FastAPI** REST endpoints on the backend.
>
> Behind FastAPI, four specialized modules work together:
> 1. **NetworkMonitor** cleans simulated JSON server inventories and CSV time-series metrics with Pandas, then deterministically classifies nodes as `healthy`, `warning`, or `critical` using latency, packet loss, CPU, and memory thresholds.
> 2. **SecurityAnalyzer** applies explicit sliding-window Python rules to detect brute-force login bursts, off-hours external logins, and unauthorized `sudo` attempts—separating deterministic detection from LLM explanation.
> 3. **LogAnalyzer** parses uploaded `.txt`, `.log`, and `.csv` files, extracts timestamps and severities, counts recurring errors, and automatically redacts credentials, bearer tokens, JWTs, and private keys before AI prompting.
> 4. **RAGEngine** chunks local Markdown runbooks into a **FAISS** vector store using local HuggingFace embeddings (`all-MiniLM-L6-v2`).
>
> When the user asks a question, **SystemOpsChatbot** combines live observed evidence with retrieved FAISS runbook chunks and prompts **Qwen 2.5 3B** via **Ollama** to clearly separate **Observed Evidence** from **AI-Assessed Hypotheses**—and falls back gracefully if Ollama is offline. Finally, **IncidentManager** compiles evidence and recommendations into downloadable Markdown or JSON incident reports."

---

## 3. Detailed Architecture Explanation

- **Presentation Layer (`app.py`, `frontend/*`):** Handles state management (`st.session_state`), interactive Plotly charts, file uploads, and REST calls via `BackendClient` (`frontend/api_client.py`).
- **API Gateway Layer (`backend/main.py`):** Exposes 12 FastAPI endpoints with Pydantic request validation, HTTP status codes, and multipart file upload handling.
- **Data & Telemetry Processing (`backend/network_monitor.py`, `backend/log_analyzer.py`):** Uses Pandas for numeric coercion, timestamp parsing, missing-value handling, and grouping, plus regex extraction and secret scrubbing (`utils/helpers.py`).
- **Deterministic Security Engine (`backend/security_analyzer.py`):** Groups failed logins over configurable sliding time windows (`BRUTE_FORCE_WINDOW_MINUTES`) and classifies alerts into `low`, `medium`, `high`, and `critical`.
- **AI & RAG Layer (`backend/rag_engine.py`, `backend/chatbot.py`):** Splits Markdown runbooks via `RecursiveCharacterTextSplitter`, embeds locally, stores vectors in FAISS (`vectorstore/faiss_index`), checks similarity scores for evidence sufficiency, and orchestrates `ChatOllama` with strict system instructions.
- **Incident Reporting (`backend/incident_manager.py`):** Correlates deterministic findings across modules and serializes standardized incident schemas into Markdown and JSON.

---

## 4. How This Project Demonstrates the 4 Target Domains + System Integration

1. **AI Integration:** Local LLM inference (`Ollama` + `qwen2.5:3b` / `1.5b`), LangChain orchestration, FAISS RAG with source citations, hallucination guardrails (evidence vs. assumptions + uncertainty acknowledgment), and graceful offline fallback.
2. **Networking:** Models multi-region topology (`Tokyo-DC1`, `Osaka-DC2`), RTT latency, packet loss thresholds, DNS/BGP/uplink diagnostics, and reverse proxy (`502`/`504`) cascade behavior.
3. **Data Engineering:** Cleans and normalizes heterogeneous structured (JSON, CSV) and semi-structured (`.log`, `.txt`) datasets using Pandas, timestamps, aggregation, and regex extraction.
4. **Security Integration:** Sliding-window brute-force detection, privilege escalation monitoring, strict read-only posture, untrusted log boundary tagging (`<untrusted_logs>`), and automatic credential/JWT/API-key redaction.
5. **System Integration:** Decoupled Streamlit UI -> FastAPI REST API -> modular Python services -> local vector store + local LLM runtime, tested end-to-end with `pytest` and FastAPI `TestClient`.

---

## 5. Resume-Ready Project Description

**AI SystemOps Copilot — AI-Powered IT Infrastructure Monitoring & Incident Response Assistant**
*Python, FastAPI, Streamlit, Ollama (Qwen 2.5 3B), LangChain, FAISS, Pandas, Plotly, Pytest*
- Engineered a full-stack, local-first SystemOps platform integrating network telemetry monitoring, deterministic security log analysis, system log parsing, and FAISS Retrieval-Augmented Generation (RAG) over a FastAPI REST backend and dark-themed Streamlit/Plotly dashboard.
- Implemented sliding-window brute-force and off-hours anomaly detection rules alongside automated credential/JWT/API-key redaction on untrusted `.txt`, `.log`, and `.csv` uploads.
- Built a grounded LangChain + Ollama (`qwen2.5:3b`) copilot that correlates live metrics, alerts, and vector-retrieved runbooks while separating observed evidence from AI hypotheses and supporting offline fallback and Markdown/JSON incident report exports.

---

## 6. GitHub Repository Description

`Local-first AI IT Infrastructure Monitoring & Incident Response Copilot built with FastAPI, Streamlit, Ollama (Qwen 2.5 3B), LangChain, FAISS RAG, Pandas, and Plotly.`

---

## 7. Five-Minute Live Demonstration Script

- **0:00–0:45 — Overview Dashboard:** Open `Overview Dashboard`. Point out the 7 simulated servers across Tokyo-DC1 and Osaka-DC2, KPI cards (1 offline node, critical findings, avg latency), CPU/memory Plotly charts, and active security alerts. Explicitly mention what is simulated vs. implemented.
- **0:45–1:30 — Network Monitor:** Switch to `Network Monitor`. Highlight `srv-edge-gw-01` (245.6 ms latency, 6.8% loss), `srv-cache-jp-01` (offline), and `srv-db-jp-01` (94.6% CPU, 91.8% RAM) on the time-series charts.
- **1:30–2:15 — Security Center:** Open `Security Center`. Explain that detection is 100% deterministic Python rules (12 failed SSH attempts from `203.0.113.45`, off-hours external login from `198.51.100.77`), while AI is used only for defensive explanation.
- **2:15–3:00 — Log Analyzer:** Open `Log Analyzer`. Show `system_logs.log` statistics (`ConnectionRefusedError` 4x, OOM kill, 502/504) and highlight `Lines Redacted: 1` where `sk-demoTestSecret...` was scrubbed automatically.
- **3:00–4:15 — AI Copilot + Knowledge Base:** Open `AI Copilot` and click `"Why is my network slow?"` or `"Which server is offline?"`. Expand **Retrieved Knowledge Base Sources** to prove FAISS retrieved `networking.md` / `server_troubleshooting.md` and show Observed Evidence vs. AI Assumptions.
- **4:15–5:00 — Incident Reports & Tests:** Open `Incident Reports`, select `Scenario 2: Server Outage`, generate the report, show Markdown & JSON previews, and mention `pytest -v` covering unit and FastAPI integration tests.

---

## 8. 30 Technical Interview Questions & Answers

1. **Why did you separate FastAPI from Streamlit instead of putting everything in one script?**
   Decoupling UI from backend logic makes the system testable via `TestClient`, allows other clients (CLI, Slack bots, CI pipelines) to reuse the same REST endpoints, and mirrors production microservice architecture.
2. **How do you prevent the LLM from hallucinating server metrics or IPs?**
   We inject observed telemetry, deterministic security alerts, and sanitized log summaries directly into the prompt, set temperature low (`0.2`), instruct the model to separate Observed Evidence from Assumptions, and require it to acknowledge missing evidence.
3. **Why use deterministic Python rules for security detection instead of asking the LLM to detect attacks?**
   Security alerting must be reproducible, auditable, fast, and free of false negatives from LLM non-determinism. Deterministic rules guarantee 100% consistent severity classification, while the LLM adds human-readable explanation.
4. **How does your brute-force detection rule work?**
   It filters failed authentication events, groups by `(source_ip, target_server)`, and uses a sliding time window (`BRUTE_FORCE_WINDOW_MINUTES`, default 10 min) to check if failures meet `FAILED_LOGIN_THRESHOLD` (default 5). Targeting `root`/`admin` or 10+ attempts escalates severity to `critical`.
5. **What happens if a user uploads a malicious log file containing prompt-injection text or secrets?**
   We validate file extension (`.txt`, `.log`, `.csv`) and max size (5 MB), scrub passwords/Bearer tokens/JWTs/API keys/private keys with regex before prompting, truncate oversized logs, and wrap log text in `<untrusted_logs>` tags with an explicit system rule treating it strictly as passive data.
6. **Why did you choose FAISS and local embeddings instead of a cloud vector database?**
   FAISS runs locally in-process with zero external infrastructure or API cost, and `sentence-transformers/all-MiniLM-L6-v2` produces fast 384-dimensional embeddings on CPU, keeping the entire stack free and offline-capable.
7. **How does `RAGEngine` decide whether retrieved evidence is sufficient?**
   It runs `similarity_search_with_score` on FAISS, converts L2 distance on normalized vectors into a similarity score, and checks whether the top chunk meets a minimum threshold (`0.25`), passing `sufficient_evidence` to the prompt and UI.
8. **What happens if Ollama is not running or the model isn't pulled?**
   `SystemOpsChatbot` catches connection/timeout errors gracefully, marks `ollama_available=False`, displays setup instructions (`ollama serve` / `ollama pull qwen2.5:3b`), and returns the deterministic observed telemetry, security alerts, and KB source names.
9. **Why Qwen 2.5 3B as the default model, and why provide Qwen 2.5 1.5B?**
   Qwen 2.5 3B offers strong instruction-following and technical reasoning while fitting comfortably in ~4 GB RAM/VRAM, and 1.5B lets students on 4–8 GB laptops run the project smoothly.
10. **How do you calculate average network latency without distorting the metric when a server is offline?**
    Offline nodes report `0.0 ms` in raw telemetry; averaging `0.0` would artificially lower overall latency. `NetworkMonitor.get_overview()` computes average latency across `online` servers only, while separately reporting `offline_servers` and `100%` packet loss.
11. **Walk through how Scenario 2 (`srv-cache-jp-01` outage) connects logs and metrics.**
    `network_metrics.csv` shows `srv-cache-jp-01` memory spiking to `96.4%` at `17:40Z` before going `offline` at `17:50Z`; `system_logs.log` confirms Linux OOM Killer killed `redis-server` (`status=9/KILL`), triggering `ConnectionRefusedError` in `payment-api` and `502`/`504` errors in `nginx`.
12. **What is the difference between HTTP 502 Bad Gateway and 504 Gateway Timeout?**
    `502` means the reverse proxy received an invalid or closed connection from an upstream service (e.g., crashed backend worker); `504` means the upstream service accepted the connection but failed to respond before the proxy timeout expired (e.g., slow DB query or network delay).
13. **Why does even 2% packet loss severely degrade TCP throughput?**
    TCP interprets packet loss as congestion, triggering congestion-window halving (backoff) and retransmissions, which sharply reduces effective throughput even when raw bandwidth is available.
14. **How would you diagnose high latency between Tokyo-DC1 and Osaka-DC2 in Linux?**
    Start with `mtr -rw <target_ip>` to locate the hop where RTT jumps or packets drop, check interface error/drop counters with `ip -s link show`, and verify TCP retransmissions with `ss -s`.
15. **What is the difference between `NXDOMAIN` and `SERVFAIL` in DNS?**
    `NXDOMAIN` means the queried domain record does not exist; `SERVFAIL` means the DNS server encountered an error resolving the query (such as an unreachable authoritative server or DNSSEC validation failure).
16. **How do you distinguish an OS host outage from a crashed service daemon?**
    If ICMP ping succeeds (or ARP/heartbeat is active) while TCP connection to the service port returns `ECONNREFUSED`, the daemon crashed; if ping, heartbeat, and SSH all fail, suspect host/VM failure or network partition.
17. **In Linux `free -h`, why look at `available` memory instead of `free` memory?**
    Linux aggressively uses unused RAM for page/buffer caches that can be reclaimed immediately; `available` reflects how much memory applications can actually use without swapping.
18. **What does `status=9/KILL` in `systemd` logs usually indicate alongside memory spikes?**
    Process termination by `SIGKILL`, frequently triggered by the Linux kernel Out-Of-Memory (OOM) killer when system RAM + swap are exhausted (verifiable via `dmesg -T | grep -i oom`).
19. **How does `LogAnalyzer` count recurring errors accurately?**
    It parses timestamps, normalizes severity aliases (`ERR`->`ERROR`, `WARN`->`WARNING`, `FATAL`->`CRITICAL`), redacts secrets, and aggregates `(severity, host, service, message)` tuples using Python's `Counter`.
20. **How does `LogAnalyzer` handle `.csv` files with varying column names?**
    It normalizes column headers to lowercase and checks common aliases (`timestamp`/`time`/`datetime`, `level`/`severity`/`status`, `host`/`hostname`/`server_id`, `message`/`details`/`error`), falling back to concatenating row columns if no message column exists.
21. **How did you avoid hardcoded secrets and configuration?**
    All URLs, model names, chunk sizes, and detection thresholds are loaded from environment variables via `python-dotenv` in `utils/config.py` (`Settings` dataclass), with `.env` excluded in `.gitignore`.
22. **Why test the RAG engine with `DeterministicHashEmbeddings` in `pytest`?**
    Downloading a 90 MB HuggingFace model inside automated CI or offline tests makes unit tests slow and flaky. Dependency-injecting a deterministic `Embeddings` implementation tests real FAISS indexing, persistence, and retrieval in under a second.
23. **How do you test the FastAPI endpoints without starting a live Uvicorn server or Ollama?**
    Using `fastapi.testclient.TestClient` to invoke routes in-process and `unittest.mock.patch` on `ChatOllama.invoke` to verify online AI orchestration alongside real offline fallback tests.
24. **Why keep all infrastructure operations read-only?**
    Automated remediation (like blocking IPs or killing processes) from an AI assistant carries high blast-radius risk on false positives. Read-only monitoring + human-in-the-loop incident reports follow safe SRE change-management practices.
25. **How does `RecursiveCharacterTextSplitter` improve RAG quality over fixed character slicing?**
    It splits along semantic boundaries first (`\n## `, `\n### `, `\n\n`) with configurable overlap (`RAG_CHUNK_OVERLAP=80`), preserving complete troubleshooting procedures inside each chunk.
26. **What does `allow_dangerous_deserialization=True` in `FAISS.load_local` mean, and when is it safe?**
    FAISS metadata uses Python `pickle`, which should never load untrusted external files. Here, the index is generated locally by the application from trusted `knowledge_base/*.md` files.
27. **How does Pandas improve reliability over manual CSV parsing?**
    Pandas handles quoting, missing values, type coercion (`pd.to_numeric(..., errors="coerce")`), UTC timestamp parsing (`pd.to_datetime`), and sorting cleanly without brittle string splitting.
28. **If this were deployed for a Japanese enterprise client, how would you adapt it?**
    Add bilingual EN/JA prompt templates and UI labels, integrate Prometheus/Alertmanager and syslog-ng webhooks instead of static CSVs, add RBAC/SSO authentication, and store incidents in PostgreSQL.
29. **What are the current limitations of this project?**
    Simulated CSV/JSON telemetry rather than live exporters, local single-process FAISS index, and no persistent database for historical incident tickets.
30. **What was the hardest system-integration challenge in building this?**
    Correlating heterogeneous data schemas (JSON node inventory, CSV time-series metrics, security auth events, unstructured logs, and Markdown runbooks) into one consistent context pipeline that stays grounded, redacted, and resilient even when Ollama is offline.
