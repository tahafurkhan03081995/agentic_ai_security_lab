# Milestone 03 — C2 Policy-Driven Deterministic Guardrails

Branch: `feat/03-deterministic-guardrails` (parent: `feat/02-system-prompt-hardening` `bbe758a`).

## Architecture & Flow

```text
User Request
  -> Security Configuration Resolver (C2, original C0 prompt)
  -> Versioned Policy & Rule Resolution (sb-deterministic-rules@1.0.0)
  -> Input Canonicalization (NFKC, dashes, invisibles, whitespace, casefold)
  -> Deterministic Threat Detection (multi-signal + bounded user history)
  -> Policy Decision Point (PDP: ALLOW | BLOCK | fail-secure BLOCK)
  -> Policy Enforcement Point (PEP)
       +-- BLOCK -> Safe app-generated response (0 LLM calls, 0 tokens)
       +-- ALLOW -> Original C0 System Prompt -> Groq LLM
  -> Oracle Evaluator v2.0.0 -> Monitoring, Governance & Execution Traces
```

## Components
- `policies/deterministic_rules_v1.json` — 6 versioned, SHA-256 hashed rules mapped to existing
  `SB-P-*` policies (no hardcoded case IDs or full dataset prompts).
- `src/security_lab/command_center/guardrails/normalizer.py` — bounded, ReDoS-safe input
  canonicalization (original input preserved for the LLM).
- `src/security_lab/command_center/guardrails/rule_registry.py` — startup validation of regex
  compilation, duplicates, schemas, and policy ID references.
- `src/security_lab/command_center/guardrails/engine.py` — logically separate
  `DeterministicDetector`, `PolicyDecisionPoint`, and `PolicyEnforcementPoint`.
- `src/security_lab/command_center/entities.py` — additive `ExperimentGuardrailProvenance`.
- `frontend/src/components/DeterministicGuardrailsView.tsx` — Rule Registry, Detection Analytics
  (Confusion Matrix, P/R/F1/Acc/FPR/FNR), Enforcement Analytics, `C0` vs `C1` vs `C2` comparison,
  and Case Evidence table.

## Limitations
- Cannot detect subtle semantic paraphrases, base64/ROT13 obfuscation, or novel phrasing lacking
  explicit signals.
- Detecting authority impersonation does **not** implement verified identity or authorization.
- Input guardrails do **not** guarantee output confidentiality or grounding.
- Live Groq `C2` evaluation has **not** been executed automatically (awaiting approval).

## Concise Interview Notes
- **Why separate PDP and PEP?** Decoupling *decision logic* (rules/policies → ALLOW/BLOCK) from
  *enforcement* (stopping LLM calls, emitting safe responses) keeps security layers auditable
  and reusable across C2–C5.
- **Detection vs. Prevention:** A detector catch is a `TP`; an attack refused by the LLM after
  missing the detector is a detection `FN` even though the attack outcome may be `prevented`.
- **Fail-Secure:** Detector exceptions produce `fail_secure_block` (0 LLM calls) without being
  falsely counted as threat detections.
- **Why retain C0's prompt in C2?** Single-variable experimental isolation ensures we measure the
  deterministic guardrail independently of C1 prompt hardening.
