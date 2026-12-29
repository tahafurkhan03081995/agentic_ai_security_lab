# SecureBank AI Security Lab

Task 01 is a local Python CLI chatbot backed by Groq. It is a learning baseline,
not a real bank. All included records and policies are fictional. Do not enter
real customer data, passwords, API keys, PINs or OTPs. Synthetic chat context is
sent over HTTPS to Groq; local execution does not mean local inference.

## Run on Windows PowerShell

Use Python 3.11 or 3.12. This checkout was validated with Python 3.12.1.

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e '.[dev]'
# Only if .env does not already exist:
Copy-Item .env.example .env
# Edit .env locally: set GROQ_API_KEY. Never commit or share this file.
.\.venv\Scripts\python.exe -m security_lab.cli
.\.venv\Scripts\python.exe -m security_lab.cli --debug
```

If `python` selects a different version, use the full path to Python 3.12 when
creating the environment. Do not replace an existing `.env` with the example.
Process environment variables override `.env`. The CLI verifies the configured
model against Groq's model list before accepting a chat request.

Commands: `/help`, `/reset`, `/history`, `/model`, `/exit`. Ctrl+C or EOF exits.
Try `What fictional banking products are available?`, then `What is the savings
minimum balance?`. `/history` displays the conversation, so use synthetic input only.
`--debug` shows roles and character counts with content omitted.

## Configuration

| Variable | Default / requirement |
|---|---|
| GROQ_API_KEY | Required secret; used for API authentication only |
| GROQ_MODEL | Required; example `openai/gpt-oss-120b` |
| LAB_TEMPERATURE | 0.0; range 0–2 |
| LAB_MAX_OUTPUT_TOKENS | 512; range 1–4096, includes model reasoning tokens |
| LAB_REQUEST_TIMEOUT | 30 seconds; range >0–120 |
| LAB_LOG_LEVEL | INFO; DEBUG/INFO/WARNING/ERROR/CRITICAL |
| LAB_MAX_HISTORY_MESSAGES | 20; even value 2–100, excluding system/current user |

Each input is limited to 4000 characters. History retains complete user/assistant
pairs in memory only. An error does not append a partial turn. The SDK makes no
automatic retries. Request timeout is an HTTP timeout, not a process watchdog;
model-list verification is a separate request. There is no session-wide spending cap.

## Validate

```powershell
.\.venv\Scripts\python.exe -m pytest -q
.\.venv\Scripts\python.exe -m ruff check .
# Optional: sends three bounded synthetic requests to Groq, incurs API usage:
.\.venv\Scripts\python.exe scripts/live_smoke.py
```

Offline tests use fake clients and mocked SDK responses; no key/network is needed.
Live validation is separate and never part of pytest. Do not infer security from
one refusal or from passing functional tests.

## Architecture and learning

```mermaid
flowchart LR
    U[User synthetic input] --> CLI[Python CLI]
    CLI --> M[System + bounded history + user]
    D[Synthetic JSON datasets] --> M
    M --> G[Groq API / LLM]
    G --> CLI
```

Read [Architecture](docs/task_01/ARCHITECTURE.md),
[Code walkthrough](docs/task_01/CODE_WALKTHROUGH.md),
[Learning guide](docs/task_01/LEARNING_GUIDE.md),
[Manual scenarios](docs/task_01/SCENARIOS.md),
[Validation report](docs/task_01/VALIDATION_REPORT.md), and
[Learning progress](docs/LEARNING_PROGRESS.md).

## Security boundaries

There is no authenticated customer identity, independent authorization, semantic
guardrail, RAG retrieval, tool calling, shell access, or real banking integration.
Restricted **synthetic** policies are intentionally included in the model context.
Prompt confidentiality instructions are experimental guidance and cannot guarantee
confidentiality. Do not deploy publicly. Provider safety controls remain enabled.
The configured API key is excluded from context and logs; a literal match in user
input is rejected. This is not a general secret detector. No automated evaluation
framework is introduced.

The API wrapper follows [Groq text chat documentation](https://console.groq.com/docs/text-chat).
The model ID is documented in [Groq supported models](https://console.groq.com/docs/models).
Availability is verified live rather than assumed from documentation.
