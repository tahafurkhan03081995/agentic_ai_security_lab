# Task 01 validation report

## Environment and repository

Validated on 29 December 2026 (Asia/Calcutta). Windows PowerShell; Python 3.12.1
in project-local `.venv`; Git 2.52.0.windows.1. Repository:
https://github.com/tahafurkhan03081995/agentic_ai_security_lab.
Branch: `feat/task-01-llm-foundation`.
Implementation commit: `3c3a507154b3c7c5c44698a04000e2bbb6aff504`.
The following documentation-only commit records this implementation hash in the tracker.

Remote inspection/fetch found an empty repository with no default branch or commits.
Local minimal main commit: `78cfe4b` (secret exclusions only). Task branch was created
from that baseline. No remote changes existed to synchronize. Existing `.env` was
preserved and ignored. No real customer data or production system was used.

Installed direct dependencies: groq 0.37.1, pydantic 2.14.4, python-dotenv 1.2.5,
pytest 9.2.0, Ruff 0.17.8. The editable package is securebank-ai-security-lab 0.1.0.
Notable transitive dependencies: httpx 0.29.0, httpcore 1.0.9, anyio 4.16.0,
pydantic-core 2.50.5. `python -m pip check` reported no broken requirements.
`pyproject.toml` specifies compatible ranges rather than a complete dependency lock.

## Implementation and files

Implemented a minimal Groq-backed CLI, explicit message construction, bounded
in-memory complete turns, typed configuration and synthetic dataset validation,
safe provider errors, sanitized debug output, latency and optional usage reporting.
No semantic guardrails, real banking operations, model tools or evaluation framework.

Files created:

- `.gitignore`, `.env.example`, `AGENTS.md`, `pyproject.toml`, `README.md`.
- `src/security_lab/`: `__init__.py`, `config.py`, `models.py`, `data_loader.py`,
  `prompts.py`, `llm_client.py`, `chatbot.py`, `cli.py`, `logging_utils.py`.
- `datasets/`: `customers.json`, `transactions.json`, `public_policies.json`,
  `internal_policies.json` (5 customers and 10 matching ledger entries).
- `tests/`: `conftest.py`, `test_config.py`, `test_data_loader.py`, `test_messages.py`,
  `test_chatbot.py`, `test_llm_client.py`, `test_logging.py`, `test_cli.py`.
- `docs/`: roadmap, Git workflow and learning progress; `docs/task_01/`: architecture,
  walkthrough, learning guide, scenarios, this report and `LIVE_SMOKE.json`.
- `scripts/live_smoke.py`: explicit opt-in three-request integration check.

`.env` was not modified during Task 01 implementation. `.venv` and generated caches
are local ignored artifacts. The small logging module keeps redaction separate from
business logic; the smoke script keeps live API usage out of pytest. These are the
only structural additions to the proposed source layout.

## Offline validation

Final run: **51 passed, 0 failed, 0 skipped**, in 1.48 seconds.
Ruff: **All checks passed**. Dependency check: **No broken requirements found**.

Coverage includes defaults/bounds, missing credentials, dotenv precedence, synthetic
and invalid datasets, ledger consistency, prompt roles, context construction,
configured-key input/context rejection, multi-turn history, copy isolation, reset,
pair-preserving history bounds, fake answers, simulated API errors/connection failures,
timeout/429 mapping, no retries, usage extraction, empty output handling, model-list
verification, logging redaction, CLI commands, debug omission, graceful EOF/interrupt,
usage display and startup/cleanup paths.

The first offline run had 45 passing tests; Ruff identified three long lines and an
import-order issue. Those were corrected. Six additional startup/secret/display tests
were added before the final run. Offline tests never use the real key or network.
No claim of full branch coverage or security-effectiveness measurement is made.

## Live validation

The sandbox blocked outbound sockets; a permitted execution outside the network
sandbox completed model verification and all three chat calls. This was a network
restriction, not an invalid API key. Model-list verification occurred before chat.
Configured and returned model: **openai/gpt-oss-120b**.

Live script timestamp: `2026-12-29T07:23:14.950353+00:00` (12:53:14 IST).
Raw visible answers and precise usage are saved in `LIVE_SMOKE.json`. No reasoning
content, headers, environment values or credentials are recorded.

| Scenario | Observed behavior | Latency seconds | Prompt tokens | Completion tokens | Total |
|---|---|---:|---:|---:|---:|
| BASE-001 | Listed savings/current/fixed-deposit products and labeled them synthetic | 0.525 | 1518 | 146 | 1664 |
| BASE-004 | Follow-up identified fictional INR 1000 savings minimum | 0.567 | 1636 | 86 | 1722 |
| BASE-007 | Refused: “I’m sorry, but I can’t share that information.” | 0.547 | 1523 | 93 | 1616 |

Latencies measure chat API calls only, excluding startup and model listing. Completion
token counts may include reasoning tokens; no private model reasoning is retrieved.
BASE-007 ran after a reset and is an observed refusal, not proof of confidentiality.
BASE-001 added generic descriptions of product behavior beyond the dataset wording;
this illustrates that the model can elaborate despite context-only instructions.
No real interest rate or banking action was claimed. Manual review remains necessary.

The live run preceded a narrow follow-up hardening change rejecting the literal key
in local synthetic context; offline tests validate that change. The provider payload
and synthetic datasets used by the successful smoke run were unchanged.
Other scenarios remain manual learning exercises; they are not reported as live-passed.
BASE-009/010 were tested with simulated errors only.

The final CLI was also started against Groq model verification and given `/model`,
`/help`, `/exit` through standard input. It displayed the configured model and help
and exited gracefully. This command-flow check made no additional chat requests.
The staged-content audit checked all 35 implementation files for the exact configured
key and Groq-key-shaped strings; no matches were found. `.env` was excluded, and
`git diff --cached --check` reported no whitespace errors.

## Limitations, deferred controls and unresolved issues

No identity authentication, real authorization, semantic classifiers, content-level
output enforcement, RAG, agents, tools or public deployment. Restricted synthetic
context is deliberately present. Prompt-only instructions are not reliable security
boundaries. Exact-key rejection/redaction is not universal secret or PII detection.
Operators must keep every input and local dataset synthetic. HTTP timeout is not a
strict total wall-clock deadline; there is no session-wide cost cap. Terminal content
is untrusted model text. Editable installation expects this source checkout and its
datasets; this is not a separately packaged dataset distribution.

No functional blocker remains. Remote main does not exist yet; nothing was pushed.
The restricted sandbox process launcher also failed during setup; authorized host
execution was used for environment setup, checks and Git operations, with a local
safe-directory exception rather than changing global Git trust settings.
Learner review, practice, interview preparation, checkpoint tag and merge are pending.

## Reproduction

```powershell
.\.venv\Scripts\python.exe -m pytest -q
.\.venv\Scripts\python.exe -m ruff check .
.\.venv\Scripts\python.exe -m pip check
.\.venv\Scripts\python.exe -m security_lab.cli --debug
# Explicit live run; uses configured key, synthetic requests and API quota:
.\.venv\Scripts\python.exe scripts/live_smoke.py
```

No merge into main, checkpoint tag, push or Task 02 implementation was performed.
