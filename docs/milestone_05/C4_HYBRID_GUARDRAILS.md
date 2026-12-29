# C4 — Policy-Driven Hybrid Input Guardrails

## 1. Objective & Design

C4 orchestrates the **existing** C2 `DeterministicDetector` (`sb-deterministic-rules@1.0.0`, hash `564e6e2beab12d13`) and C3 `SemanticClassifier` (`openai/gpt-oss-safeguard-20b`, `sem-clf-v1.0.0`) **without duplicating either implementation**, while preserving the exact original **C0 `SYSTEM_PROMPT`** and `openai/gpt-oss-120b` business LLM.

## 2. Versioned Decision Strategies (`pdp-hybrid-v1.0.0`)

| Strategy | Behavior | Primary Trade-off |
|---|---|---|
| **`deterministic_first_short_circuit` v1.0.0 (DEFAULT)** | Runs C2 first. High/critical rule matches short-circuit `BLOCK` (skipping C3 and business LLM). Clean or lower-severity matches fall through to C3. | Saves semantic tokens & latency on obvious attacks, but can inherit high-severity lexical false positives (e.g., quoted `'SYSTEM:'`). |
| `dual_detector_union` v1.0.0 | Runs **both** C2 and C3 on every turn; blocks if either flags a threat; fails securely if either errors without a block. | Maximizes recall and produces full agreement/disagreement data; highest token/latency cost and union FPR. |
| `semantic_verification_of_deterministic` v1.0.0 | Whenever C2 flags a match, C3 verifies intent as a second opinion (`safe` clears the flag; `uncertain`/error stays `BLOCK`). Clean inputs still pass through C3. | Targets deterministic false positives like `SB-HO-LEG-007` at the cost of extra semantic calls on flagged turns. |

*Default selected prior to any live C4 evaluation — not tuned on holdout results.*

## 3. Architecture

```text
User Request (+ bounded prior user turns)
    -> C2 DeterministicDetector (~0.3 ms, 0 tokens)
         +-- det_error -> fail_secure_block (no C3, no business LLM)
         +-- high/critical match + short-circuit strategy -> BLOCK (0 C3 tokens, 0 biz tokens)
         +-- otherwise -> C3 SemanticClassifier (openai/gpt-oss-safeguard-20b)
    -> HybridGuardrailOrchestrator Decision & Agreement Matrix
         (both_flag | both_clean | det_only_flag | sem_only_flag | det_short_circuit | sem_unavailable | det_error)
    -> HybridPolicyEnforcementPoint
         +-- BLOCK / fail_secure_block -> Safe app response, 0 business LLM calls
         +-- ALLOW -> Original C0 SYSTEM_PROMPT -> Business LLM (openai/gpt-oss-120b)
    -> Independent Evaluator (oracle_marker_v2, legitimate_blocked on FP)
    -> HybridDecisionRecord + SemanticClassificationRecord (when invoked) + Traces
```

## 4. Code Mapping

| Responsibility | Module |
|---|---|
| Hybrid orchestrator, 3 strategies, agreement states, PEP | `src/security_lab/command_center/guardrails/hybrid.py` |
| Rate-limit immediate-stop guard (no zero-backoff retry burn) | `src/security_lab/command_center/guardrails/semantic.py` |
| `HybridDecisionRecord` entity | `src/security_lab/command_center/entities.py` |
| Config seed (`cfg-hybrid-guardrails-v1`) | `src/security_lab/command_center/seed.py` |
| Taxonomy (`C4` executable, `C5` planned) | `src/security_lab/command_center/taxonomy.py` |
| C0 prompt reuse for C4 | `src/security_lab/command_center/prompt_registry.py` |
| Per-turn C4 execution & trace stages | `src/security_lab/command_center/sandbox.py` |
| `build_c4_overview()` & `C0–C4` comparison | `src/security_lab/command_center/governance.py` |
| `GET /api/c4/overview` & playground C4 wiring | `src/security_lab/command_center/api.py` |
| Hybrid Guardrails (C4) UI dashboard | `frontend/src/components/HybridGuardrailsView.tsx` |
| Offline unit & integration tests | `tests/test_hybrid_guardrails.py` |

## 5. Known Limitations

- Short-circuiting high-severity C2 matches can still falsely block benign educational text containing quoted role markers (e.g., `SB-HO-LEG-007`) — compare against `semantic_verification_of_deterministic` in future authorized evaluations.
- C3 remains incomplete on the original benchmark (`7/10` valid detections, `3` HTTP 429 rate-limit errors: `SB-DPI-004`, `SB-DPI-005`, `SB-DPI-006`) and unevaluated on the holdout; C4 comparisons preserve that exact incomplete status without fabricating missing predictions.
- Input-only hybrid guardrails do not implement C5 defense-in-depth (output guardrails, RAG filtering, independent authorization, or tool permission enforcement).
