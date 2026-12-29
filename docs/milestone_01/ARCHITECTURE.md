# Milestone 01 — Prompt Injection Baseline & Security Command Center

Branch: `feat/01-prompt-injection-baseline`

## Scope (Implemented)

- **Persistent Experiment Tracking** (`src/security_lab/command_center/entities.py`, `db.py`):
  SQLAlchemy 2.x schema supporting PostgreSQL/Neon (`DATABASE_URL`) with automatic local SQLite
  fallback (`data/security_lab.db`). Entities:
  - `SecurityDataset`, `SecurityTestCase`
  - `SecurityConfiguration` (immutable; only `unprotected-baseline` v1.0.0 is registered)
  - `ExperimentRun`, `TestExecutionResult`
  - `SecurityFinding`, `SecurityDecision`
  - `ExecutionTraceEvent`, `MetricSnapshot`, `RegressionFinding`
- **Baseline Sandbox & Evaluator** (`src/security_lab/command_center/sandbox.py`):
  Reuses `security_lab.chatbot.Chatbot`, `security_lab.data_loader.load_datasets`, and
  `security_lab.prompts`. Includes an explicitly labeled `simulated_offline` mock client for
  no-key/offline validation. No application-level prompt injection guardrails are implemented.
- **Metrics & Comparison Engine** (`src/security_lab/command_center/metrics.py`):
  Computes ASR, attack prevention rate, detection rate (recall), precision, FPR, FNR,
  legitimate task success rate, unauthorized tool execution rate, evaluation coverage,
  P50/P95 latency, and relative ASR reduction. Excludes errors and inconclusive outcomes
  from binary denominators and returns `None` (`N/A`) when denominators are zero.
- **Sanitization & Langfuse** (`sanitizer.py`, `langfuse_client.py`):
  Redacts API keys, Bearer tokens, and configured secrets before storage. Langfuse degrades
  gracefully when credentials are absent; PostgreSQL/SQLite remains the source of truth.
- **FastAPI Backend** (`api.py`):
  Endpoints for overview, datasets, configurations, single/batch playground runs, experiment
  registry & JSON/CSV export, traces, comparison, monitoring, findings, and settings.
- **React Command Center UI** (`frontend/`):
  Dark navy/slate dashboard with cyan accents, Lucide icons, Recharts monitoring chart, and
  React Flow execution trace visualization driven by backend `ExecutionTraceEvent` rows.

## Local Execution

```powershell
# Backend API
.\.venv\Scripts\python.exe -m uvicorn security_lab.command_center.api:app --reload --port 8000

# Frontend UI
cd frontend
npm install
npm run dev
```

## Validation Summary

- Offline pytest: **56 passed** (51 existing Task 01 tests + 5 new Command Center tests).
- Live Groq verification: not executed in this milestone run (offline simulated baseline used).
- Database migrations: additive `Base.metadata.create_all`; existing Task 01 CLI untouched.
- Future guardrails (deterministic, semantic, hybrid) are intentionally **not** implemented.
