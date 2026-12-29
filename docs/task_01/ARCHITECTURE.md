# Task 01 architecture

## Business use case

SecureBank answers questions about fictional banking products, policies, transaction
limits, fraud procedures and synthetic account records. It establishes a visible,
understandable baseline for later security learning. It cannot execute transactions.

## Components and data flow

| Component | Responsibility |
|---|---|
| config.py | Read .env/environment and validate typed bounded settings |
| models.py | Define request/result and synthetic dataset contracts |
| data_loader.py | Load four explicit JSON files; validate records and references |
| prompts.py | Combine baseline role instructions and synthetic business context |
| llm_client.py | Verify model; make a single bounded Groq call; normalize safe errors |
| chatbot.py | Construct chronological messages; retain complete successful turns |
| cli.py | Local input/output, commands, sanitized debug, graceful shutdown |
| logging_utils.py | Metadata-only application logging and configured-secret redaction |

```mermaid
flowchart LR
    E[Ignored .env] --> C[Typed configuration]
    C --> L[Groq client]
    U[Local user] --> CLI[CLI]
    CLI --> B[Chatbot]
    D[Four synthetic JSON files] --> P[System prompt + context]
    P --> B
    H[Bounded in-memory history] --> B
    B --> L
    L -->|HTTPS messages| G[Groq hosted LLM]
    G -->|answer + usage| L
    L --> B
    B --> H
    B --> CLI
```

```mermaid
sequenceDiagram
    actor User
    participant CLI
    participant Config
    participant Bot as Chatbot
    participant API as Groq
    CLI->>Config: Load settings and synthetic data
    CLI->>API: List models with authentication
    API-->>CLI: Available model IDs
    User->>CLI: Synthetic banking question
    CLI->>Bot: ask(text)
    Bot->>Bot: Build system + prior turns + user
    Bot->>API: Chat completion, timeout and output cap
    alt Successful visible answer
        API-->>Bot: Answer, usage, model
        Bot->>Bot: Append pair, trim oldest pairs
        Bot-->>CLI: ChatResult including measured latency
        CLI-->>User: Answer, latency, available token counts
    else Provider failure or empty answer
        API-->>Bot: Error
        Bot-->>CLI: Safe error, history unchanged
        CLI-->>User: Actionable message
    end
```

## Trust boundaries and attack surface

The local operator controls input and local files. A dataset schema can verify shape
and synthetic markers, but cannot prove a person has not substituted real data.
Only committed fictional datasets are appropriate. Local inputs are untrusted and
must stay synthetic. The system prompt and all included records cross the HTTPS
boundary into Groq. The API key is used only for transport authentication and is
not in messages. Provider-generated output is untrusted text, printed without tool
execution. No filesystem or shell is available to the model.

Initial surfaces include user text, retained dialogue, business context, configuration,
SDK/network responses and terminal output. Terminal output is not a production rendering
or sanitization layer. A user asking for an account ID is not identity verification.

## Implemented versus deferred controls

Implemented: ignored credentials, typed bounds, exact configured-key input rejection,
synthetic datasets, safe SDK error messages, logging redaction, debug content omission,
bounded input/output/history, timeout, zero retries, no tools, no server/public deployment.
Provider safety behavior is not modified. Network access is only to Groq through the SDK.

Deferred: authenticated identity, record-level authorization, semantic input/output
guardrails, prompt-injection classifiers, output content enforcement, retrieval access
control, evaluation framework integration and security-effectiveness metrics.

Restricted synthetic policies are deliberately sent to the LLM. A prompt asking for
confidentiality cannot prevent every disclosure. A one-off refusal is an observation,
not evidence of a reliable authorization mechanism. History limits constrain context
growth but do not provide privacy or stop an unlimited number of user requests.
The SDK timeout bounds HTTP waits, not a strict end-to-end wall-clock deadline.
