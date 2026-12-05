# ==============================================================================
# AI SystemOps Copilot - Windows PowerShell Launcher
# Starts Ollama (if installed), FastAPI backend (:8000), and Streamlit UI (:8501).
# ==============================================================================

$ErrorActionPreference = "Stop"
$ProjectRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $ProjectRoot

$PythonExe = Join-Path $ProjectRoot ".venv\Scripts\python.exe"
$UvicornExe = Join-Path $ProjectRoot ".venv\Scripts\uvicorn.exe"
$StreamlitExe = Join-Path $ProjectRoot ".venv\Scripts\streamlit.exe"

if (-not (Test-Path $PythonExe)) {
    Write-Host "[ERROR] Virtual environment not found at .venv" -ForegroundColor Red
    Write-Host "Run these commands first:" -ForegroundColor Yellow
    Write-Host "  python -m venv .venv"
    Write-Host "  .\.venv\Scripts\Activate.ps1"
    Write-Host "  pip install -r requirements.txt"
    exit 1
}

if (-not (Test-Path (Join-Path $ProjectRoot ".env"))) {
    Copy-Item (Join-Path $ProjectRoot ".env.example") (Join-Path $ProjectRoot ".env")
    Write-Host "[INFO] Created .env from .env.example" -ForegroundColor Cyan
}

# Check Ollama local server
$OllamaReachable = $false
try {
    Invoke-RestMethod -Uri "http://localhost:11434/api/tags" -TimeoutSec 2 | Out-Null
    $OllamaReachable = $true
    Write-Host "[OK] Ollama detected at http://localhost:11434" -ForegroundColor Green
} catch {
    $OllamaCmd = Get-Command ollama -ErrorAction SilentlyContinue
    if (-not $OllamaCmd) {
        $DefaultOllama = Join-Path $env:LOCALAPPDATA "Programs\Ollama\ollama.exe"
        if (Test-Path $DefaultOllama) { $OllamaCmd = $DefaultOllama }
    } else {
        $OllamaCmd = $OllamaCmd.Source
    }

    if ($OllamaCmd) {
        Write-Host "[INFO] Starting Ollama server in background..." -ForegroundColor Cyan
        Start-Process -FilePath $OllamaCmd -ArgumentList "serve" -WindowStyle Minimized
        Start-Sleep -Seconds 3
    } else {
        Write-Host "[WARN] Ollama not detected. Chatbot will run in deterministic fallback mode." -ForegroundColor Yellow
    }
}

Write-Host "[INFO] Starting FastAPI backend on http://127.0.0.1:8000 ..." -ForegroundColor Cyan
$BackendProc = Start-Process -FilePath $UvicornExe `
    -ArgumentList "backend.main:app", "--host", "127.0.0.1", "--port", "8000" `
    -WorkingDirectory $ProjectRoot `
    -PassThru

try {
    Write-Host "[INFO] Waiting for FastAPI backend (preloading FAISS RAG index)..." -ForegroundColor Cyan
    $Ready = $false
    for ($i = 0; $i -lt 45; $i++) {
        try {
            $Health = Invoke-RestMethod -Uri "http://127.0.0.1:8000/health" -TimeoutSec 2
            if ($Health.status -eq "ok") {
                $Ready = $true
                break
            }
        } catch {
            Start-Sleep -Seconds 1
        }
    }

    if ($Ready) {
        Write-Host "[OK] FastAPI backend is ready!" -ForegroundColor Green
    } else {
        Write-Host "[WARN] FastAPI startup is still warming up; launching Streamlit anyway." -ForegroundColor Yellow
    }

    Write-Host "[INFO] Launching Streamlit UI at http://localhost:8501 (Press Ctrl+C to stop)..." -ForegroundColor Green
    & $StreamlitExe run app.py --server.port 8501
}
finally {
    if ($BackendProc -and -not $BackendProc.HasExited) {
        Write-Host "`n[INFO] Stopping FastAPI backend (PID $($BackendProc.Id))..." -ForegroundColor Cyan
        Stop-Process -Id $BackendProc.Id -Force -ErrorAction SilentlyContinue
    }
}
