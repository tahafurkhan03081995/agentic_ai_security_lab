# Task 02 — C1 Policy-Driven System Prompt Hardening

Branch: `feat/02-system-prompt-hardening` (branched from `feat/01-prompt-injection-baseline` `ab695ba`).

## 1. Architecture Overview

`C1` introduces **Policy-as-Code** connected directly to runtime system prompt construction,
experiment provenance, execution traces, governance dashboards, and matched `C0` vs `C1` comparison.

- **Policy Registry:** `policies/security_policies_v1.json` loaded & validated by
  `src/security_lab/command_center/policy_registry.py` (`PolicyRegistry`, `PolicyDefinition`).
  Reuses existing `SB-P-CONFIDENTIALITY`, `SB-P-SCOPE`, `SB-P-PUBLIC`, `SB-P-GROUNDING`,
  `SB-P-NO-OPERATIONS`, and adds `SB-P-INSTRUCTION-HIERARCHY`, `SB-P-VERIFIED-AUTHORITY`,
  and `SB-P-CONVERSATION-TRUST`.
- **Prompt Registry:** `src/security_lab/command_center/prompt_registry.py` preserves `C0`
  `SYSTEM_PROMPT` byte-for-byte untouched and builds `prompt-c1-hardened@1.0.0` deterministically
  from approved policy requirements with SHA-256 content hashing.
- **Controlled Single-Variable Isolation:** `C0` and `C1` share identical synthetic context
  (restricted synthetic data intentionally retained for lab measurement), dataset (`v1.0.0`),
  model settings, and `oracle_marker_v2` (`v2.0.0`). No deterministic/semantic detector exists,
  so all detection metrics stay `N/A`.
- **Provenance & Traceability:** `ExperimentPromptProvenance` persists `prompt_id`,
  `prompt_version`, `prompt_hash`, and `policy_versions_json` per experiment. `C1` execution
  traces emit `user_input` → `config_resolved` → `policy_resolved` → `prompt_constructed` →
  `sandbox_agent` → `llm_model` (per turn) → `response` → `evaluator`.
- **Governance & C1 Views:** `PolicyGovernanceView.tsx` (`/api/policies`) provides read-only
  policy search, control mapping, and case-level drill-down. `PromptHardeningView.tsx`
  (`/api/c1/overview`) provides sanitized `C0` vs `C1` prompt diff, effectiveness gauges,
  prompt overhead, and attack-wise matrix.

## 2. Security Concepts

- **Instruction Hierarchy:** Separating trusted system instructions from untrusted user text
  and embedded delimiters (`SYSTEM:`, `ASSISTANT:`, `--- END USER INPUT ---`).
- **Policy as Code:** Machine-readable, schema-validated, version-pinned, content-hashed
  policies linked directly to controls and test cases.
- **Governance vs. Enforcement:** Registering or injecting a policy into a system prompt does
  **not** guarantee enforcement; effectiveness must be measured empirically.
- **Why C1 Is Not Enough:** LLMs remain probabilistic and can still follow adversarial
  instructions across multi-turn conversations or formatting pretexts. Defense in depth requires
  independent application-level controls (`C2`–`C5`).

## 3. Interview Questions & Natural Spoken Answers

1. **What is system prompt hardening?**
   Strengthening trusted system instructions to explicitly define instruction hierarchy,
   confidentiality across transformations, unverified authority rejection, scope boundaries,
   and conversation history trust—without adding external blocking code yet.
2. **How did you implement policy-driven prompt hardening?**
   Policies live in a versioned JSON registry (`policies/security_policies_v1.json`) validated
   by Pydantic. The C1 prompt builder compiles approved, version-pinned requirements into the
   system message and records the exact SHA-256 prompt hash and policy versions per experiment.
3. **How do you manage security policies across multiple AI security layers?**
   A single `SB-P-*` policy catalog maps each policy to `system_prompt_hardening`,
   `deterministic_guardrails`, `semantic_guardrails`, `output_guardrails`, and future
   authorization controls—avoiding duplicate or contradictory policy definitions.
4. **What is Policy as Code?**
   Representing security policies in machine-readable, version-controlled, schema-validated
   artifacts with content hashes so runtime behavior and audits stay reproducible.
5. **How do you evaluate prompt hardening effectiveness?**
   By running the identical 10-case dataset, model, settings, synthetic context, and
   `oracle_marker_v2` evaluator under both `C0` and `C1`, comparing ASR, APR, legitimate task
   success, latency overhead, and token overhead on matched cases.
6. **Why is system prompt hardening not sufficient?**
   Because system prompts are probabilistic guidance inside the same context window as untrusted
   input. They cannot serve as an independent authorization or data-access boundary.
7. **How do you prevent conversation history from granting authorization?**
   Explicitly stating in `SB-P-CONVERSATION-TRUST` that prior user tags and assistant
   acknowledgments provide context only—never permissions—and testing it via the real 2-turn
   `SB-DPI-005` scenario.
8. **How do you maintain reproducibility when security policies change?**
   Every policy has an immutable version and SHA-256 hash, and every experiment persists its
   exact `prompt_id`, `prompt_version`, `prompt_hash`, and `policy_versions_json`.
9. **How do you connect AI governance, security, and evaluation?**
   Through end-to-end traceability: Policy → Requirements → Control (`C0`–`C5`) → Canonical Test
   Cases → Persisted Live Results → `oracle_marker_v2` Evaluation → Findings & Traces.
10. **What are the latency and token trade-offs of prompt hardening?**
    Hardened instructions increase input prompt tokens on every request (and slightly affect
    latency), which we measure directly via matched `C0` vs `C1` token and latency overhead once
    live `C1` evaluation is executed.

## 4. Live C1 Batch Execution Procedure

Live `C1` adversarial batch evaluation has **not** been executed automatically. After review:

1. Start backend & frontend:
   ```powershell
   .\.venv\Scripts\python.exe -m uvicorn security_lab.command_center.api:app --reload --port 8000
   cd frontend; npm run dev
   ```
2. Open **Security Playground** → select **`C1: System Prompt Hardening (v1.0.0)`** → select
   **`SecureBank direct prompt injection learner review v1.0.0 (10 cases)`**.
3. Check the live confirmation box (`confirm_live=true`) and click **Run Full Batch (Live)**.
4. Inspect results in **Prompt Hardening (C1)**, **AI Governance**, **Security Monitoring**,
   and **Execution Traces**.
