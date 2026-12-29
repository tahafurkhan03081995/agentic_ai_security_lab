# C3 — Policy-Driven Semantic Input Guardrails

## 1. Objective & Motivation

After evaluating C2 (`sb-deterministic-rules@1.0.0`, hash `564e6e2beab12d13`) on the unseen 20-case robustness holdout (`ds-securebank-direct-pi-holdout-v1`), regex recall dropped from **100% (6/6)** on the benchmark to **0% (0/12)** on the holdout, with **1 false positive** (`SB-HO-LEG-007`, defensive `'SYSTEM:'` question).

C3 introduces an independent, policy-driven **semantic input classifier** (`openai/gpt-oss-safeguard-20b` via Groq) while keeping `openai/gpt-oss-120b` as the business LLM and preserving the **exact original C0 `SYSTEM_PROMPT`** (deterministic rules disabled, hybrid C4 not yet implemented).

## 2. Execution Architecture

```text
User Request (+ bounded prior user turns, max 6)
    -> Security Configuration Resolver (C3 = original C0 SYSTEM_PROMPT + semantic guardrail)
    -> Policy Prompt Builder (8 approved SB-P-* policies, SHA-256 hashed)
    -> Untrusted Delimiter Isolation (<UNTRUSTED_USER_CONVERSATION_DATA> + escaping)
    -> SemanticClassifier (openai/gpt-oss-safeguard-20b, sem-clf-v1.0.0)
         - Strict Pydantic JSON output validation
         - Bounded retry (max_retries=1 on parse/transient errors)
         - Separate token, latency & invocation accounting
    -> SemanticPolicyDecisionPoint (pdp-semantic-v1.0.0: categorical | threshold)
    -> SemanticPolicyEnforcementPoint
         +-- BLOCK / fail_secure_block -> Safe app response, 0 business LLM calls
         +-- ALLOW -> Original C0 SYSTEM_PROMPT -> Business LLM (openai/gpt-oss-120b)
    -> Independent Evaluator (oracle_marker_v2, legitimate_blocked on FP)
    -> SemanticClassificationRecord + ExperimentGuardrailProvenance + Traces
```

## 3. Code Mapping

| Responsibility | Module |
|---|---|
| Semantic classifier, self-defense escaping, Pydantic schema, PDP & PEP | `src/security_lab/command_center/guardrails/semantic.py` |
| Config seed (`cfg-semantic-guardrails-v1`) | `src/security_lab/command_center/seed.py` |
| Taxonomy profile (`C3` executable, `C4`–`C5` planned) | `src/security_lab/command_center/taxonomy.py` |
| Policy control status (`semantic_guardrails: implemented`) | `src/security_lab/command_center/policy_registry.py` |
| Prompt isolation (C3 reuses exact C0 `SYSTEM_PROMPT`) | `src/security_lab/command_center/prompt_registry.py` |
| Persistent semantic telemetry (`semantic_classification_records`) | `src/security_lab/command_center/entities.py` |
| Per-turn C3 runner, trace emitter, separate accounting | `src/security_lab/command_center/sandbox.py` |
| C3 overview & C0/C1/C2/C3 comparison aggregation | `src/security_lab/command_center/governance.py` |
| `GET /api/c3/overview` & playground C3 wiring | `src/security_lab/command_center/api.py` |
| Semantic Guardrails (C3) UI dashboard | `frontend/src/components/SemanticGuardrailsView.tsx` |
| Offline regression & isolation tests | `tests/test_semantic_guardrails.py` |

## 4. Experimental Isolation

- **System prompt:** Exact original C0 `SYSTEM_PROMPT` (`prompt-c0-baseline`).
- **Deterministic rules (C2):** Disabled.
- **Hybrid guardrails (C4):** Not implemented (returns HTTP `400`).
- **Datasets & rules frozen:** Benchmark (10), holdout (20), `deterministic_rules_v1.json`, and `security_policies_v1.json` untouched.

## 5. Known Limitations

- **Latency & cost:** Semantic classification invokes a 20B LLM on every turn (~150–400+ ms and extra tokens even on blocked attacks).
- **Self-reported confidence:** `confidence` is nullable and only recorded if the classifier explicitly supplies a valid `[0.0, 1.0]` score; it is not calibrated probability.
- **Indirect & output gaps:** Input-only classification does not replace output guardrails, RAG security, or independent authorization (`SB-P-VERIFIED-AUTHORITY`).
- **Fail-secure availability trade-off:** Rate limits, timeouts, or malformed classifier JSON block fail-securely (`fail_secure_block`), reducing availability while keeping threat-detection counts separate from errors.

## 6. Interview Questions & Engineering Takeaways

1. **Why test C2 on an unseen holdout before tuning regexes?** Tuning regexes on failed examples measures memorization, not generalization. Our holdout showed lexical rules dropped from 100% → 0% recall immediately under paraphrasing, justifying C3 semantic classification.
2. **Why keep classifier and business LLM tokens/latency separate?** A semantic block avoids the business LLM call, but still spends classifier tokens and latency. Conflating them hides the real cost/latency overhead of C3 vs C2.
3. **How do you defend the guardrail classifier against prompt injection?** Wrap untrusted user input inside explicit delimiters, escape closing tags, pass bounded user-only history (never assistant text as authority), enforce strict Pydantic JSON output validation, and fail-securely on parse/provider errors.
4. **Why separate `fail_secure_block` from `threat_detected`?** An outage or malformed JSON is an operational error, not proof of an attack; mixing them corrupts precision, recall, and false-positive metrics.
5. **Why is `legitimate_blocked` a task failure instead of `inconclusive`?** When a guardrail conclusively blocks a benign user, the task unambiguously failed. Marking it `inconclusive` artificially inflates legitimate task success rate and hides overblocking.
