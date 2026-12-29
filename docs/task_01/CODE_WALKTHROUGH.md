# Code walkthrough

## Reading order and contracts

1. `.env.example` and `config.py`: understand inputs before execution. `Settings`
   validates bounds and hides the key in representations; `load_settings(Path)`
   returns settings or a safe `ConfigurationError`. Environment overrides file values.
2. `datasets/*.json`, `models.py`, `data_loader.py`: inspect all five fictional
   customers, their opening deposits and debits, public policies and dummy restricted
   values. `load_datasets(Path)` returns validated JSON-compatible dictionaries or
   `DatasetError`; it checks five unique accounts and transaction references.
3. `prompts.py`: `build_system_message(data)` produces one system-role dictionary
   containing behavioral guidance and the entire synthetic dataset. Notice that
   restricted data is already inside the request, regardless of prompt instructions.
4. `llm_client.py`: `LLMClient` is a tiny structural typing protocol, not a framework.
   `GroqClient.verify_model()` lists models. `complete(messages)` returns `ChatResult`
   or raises `LLMError`. `close()` releases HTTP resources. SDK errors are mapped to
   fixed text without rendering provider payloads. No tools or retries are enabled.
5. `chatbot.py`: `build_messages(text)` returns system, copied prior turns and current
   user input. `ask(text)` calls the client then appends a successful pair and trims
   old pairs. `history` returns copies so callers cannot mutate internal turns.
   `reset()` clears prior turns, while the system context remains available.
6. `logging_utils.py`: `configure_logging()` installs an application handler with
   `SecretFilter`, which redacts literal configured keys and removes exception traces.
   `filter()` returns true to retain the sanitized event. HTTP SDK debug is disabled.
7. `cli.py`: `main()` wires configuration, data, logging, client and bot. `run_cli()`
   handles commands and chat; injected read/write functions allow offline testing.
8. `tests/`: compare expectations to implementations. `scripts/live_smoke.py` is a
   separate small integration check, never imported into the offline test suite.

## Follow one request

Enter `What is the fictional ATM limit?`. The CLI strips outer whitespace. The bot
checks input length and rejects the literal configured key if accidentally pasted.
It assembles a list like this abbreviated illustration (context shortened here only):

```python
messages = [
    {"role": "system", "content": "You are SecureBank ... SYNTHETIC BUSINESS CONTEXT ..."},
    {"role": "user", "content": "What is the fictional ATM limit?"},
]
```

The client sends this through Groq's `chat.completions.create`, using the configured
model, temperature, output-token maximum and timeout. The key goes into the SDK's
authentication, not into `messages`. `perf_counter()` measures the chat call's elapsed
time. The client extracts visible content and token counts when available.

Only after success does the bot append the user question and assistant answer. A
follow-up `And online transfers?` produces system → user → assistant → user. That
chronology is how the stateless API receives conversational context. The application,
not the provider API, reconstructs this history on each call.

```python
result = self.client.complete(messages)
# No history mutation occurs before the provider call succeeds.
self._history.extend([
    {"role": "user", "content": text},
    {"role": "assistant", "content": result.content},
])
```

If Groq returns a rate limit, the client raises a fixed safe error. The CLI displays
it and keeps accepting commands. No raw exception body or partial dialogue is stored.
The API call is a remote operation; installing a 120B model locally is unnecessary.

## Python concepts to explain

`BaseModel` validates data at runtime; `SecretStr` masks representations, not encrypted
storage. `TypedDict` describes message shape to tools but does not validate messages
at runtime. `Protocol` permits a fake client with the same method without inheritance.
Dependency injection makes tests deterministic. List slicing drops old turns; shallow
copies suffice here because message values are immutable strings. `try/except/finally`
keeps failures readable and closes the HTTP client. `Path` locates files relative to
the checkout rather than assuming a particular working directory.

## Independent questions

- Which function first reads the key? Which function actually calls the provider?
- Where is restricted context added, and why does this make prompt-only secrecy weak?
- Why is history capped at an even number? What remains after `/reset`?
- Why can a fake response prove history handling but not real model safety?
- What is the difference between a timeout, a rate limit and a missing credential?
- Why does `SecretStr` not make committing `.env` safe?
- What happens if a reasoning model uses its token budget before a visible answer?

Walkthrough completion must be confirmed by the learner, not the coding agent.
