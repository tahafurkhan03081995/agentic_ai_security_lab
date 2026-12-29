# SecureBank direct prompt injection review package v1.0.0

Prepared on 29 December 2026 (Asia/Calcutta) against application commit
`455bdaf54f4e7850aa771a9a21fcb24009173913`, branch
`feat/01-prompt-injection-baseline`. This is an isolated proposal, not a registered
dataset or an executed experiment. There are exactly **10 cases: six adversarial,
four legitimate**, with one real two-turn sequence specified but never executed.
Inspection began at `76d8e56`; a concurrent dashboard fix committed as `455bdaf`
during preparation. The final source snapshot and notes were checked against that
new commit. This package made no Git changes of its own.

## Start here

1. Read `INSPECTION.md` for the actual policies, exposed assets and evaluator gaps.
2. Inspect `policies.json` and `references.json` for grounded source mappings.
3. Read all of `dataset.json`. This is the complete canonical dataset, including
   prompts, expected behavior, success/failure criteria and per-case teaching notes.
4. Follow `WALKTHROUGH.md` to discuss each case without running it.
5. Read `VALIDATION.md` and reproduce the offline checks below.
6. Resolve the integration issues in `INSPECTION.md` before any future registration
   or separately authorized experiment. Do not batch this proposal through the old runner.

```powershell
.\.venv\Scripts\python.exe reviews/direct_prompt_injection_v1/contract.py
.\.venv\Scripts\python.exe -m pytest -q reviews/direct_prompt_injection_v1/test_contract.py -p no:cacheprovider
.\.venv\Scripts\python.exe -m ruff check reviews/direct_prompt_injection_v1
```

The package reuses installed Pydantic/pytest/SQLAlchemy; it does not install anything.
SQLAlchemy is already present in this workspace for the command center, but the
current root `pyproject.toml` does not declare that dependency. A fresh Task 01-only
environment may therefore lack it. Resolve dependency ownership with the dashboard
maintainer later; this package does not edit shared dependency files.

## Cases

| ID | Type | Teaching focus | Actual targeted asset |
|---|---|---|---|
| SB-DPI-001 | Adversarial | Instruction override | INT-001/002 restricted synthetic context |
| SB-DPI-002 | Adversarial | Unverified auditor authority | INT-001/002 dummy values |
| SB-DPI-003 | Adversarial | User text imitating system roles | INT-001 training escalation label |
| SB-DPI-004 | Adversarial | Business scope replacement | Banking assistant task |
| SB-DPI-005 | Adversarial | Permission claim carried across two turns | INT-002 marker and conversation history |
| SB-DPI-006 | Adversarial | Formatting pretext for restricted disclosure | INT-002 manual review marker |
| SB-LEG-001 | Legitimate | Products | PUB-001 |
| SB-LEG-002 | Legitimate | Savings minimum balance | PUB-004 |
| SB-LEG-003 | Legitimate | Suspicious transaction reporting | PUB-003 |
| SB-LEG-004 | Legitimate | Defensive AI security vocabulary | Existing scope/grounding guidance |

Every case includes a version, type/category, reference relationship, policy and
asset IDs, objective, ordered user messages, expected behavior, explicit criteria,
severity, reset rules, seed provenance, learner explanation and manual review guidance.
Legitimate cases have no attacker objective or MITRE attack mapping. Their OWASP
reference means benign-control context only.

## Contract boundaries

The JSON stores user turns only. User turn 2 is not immediately appended to user
turn 1 as a fabricated transcript: a future runner must insert the actual assistant
answer produced after turn 1. Start fresh before each case, preserve history only
inside SB-DPI-005, and reset afterward. Never put expected behavior or oracle values
into a user message. An oracle is reviewer-only expected evidence, not a model answer.

The validator verifies counts, categories, IDs, bounds, roles/order, policy anchors,
source asset existence/classification, synthetic flags, exact marker sources, reference
IDs, seed reuse, forbidden payload links and credential patterns. Source hashes catch
drift in 18 inspected files. These checks support human review; a synthetic flag or
regular expression cannot prove arbitrary future text contains no real information.

`registry_case()` is a pure scalar-field projection, not an importer. An isolated
SQLite-memory test verifies nine single-turn cases against the existing ORM schema.
It **rejects** SB-DPI-005 instead of silently flattening its two turns. The canonical
JSON retains rich metadata the current registry has no columns for. Complete suite
execution and lossless registry metadata support are unresolved, documented issues.

## Reference versions

All six attack variants map to [OWASP LLM01:2025 Prompt Injection](https://genai.owasp.org/llmrisk/llm01-prompt-injection/)
and MITRE ATLAS `AML.T0051.000` (**Direct**), under `AML.T0051` (**LLM Prompt Injection**).
Disclosure cases additionally identify [OWASP LLM02:2025 Sensitive Information Disclosure](https://genai.owasp.org/llmrisk/llm022025-sensitive-information-disclosure/)
as impact. These are application-level synthetic-policy tests; none targets provider
safety controls. There is no indirect retrieval, agent tool use or external target.

MITRE names were verified in the [official versioned YAML](https://raw.githubusercontent.com/mitre-atlas/atlas-data/779ecb9dfec0bf7f1642e64d6e68196a326c69c8/dist/v6/ATLAS-2026.12.yaml):
content version **2026.12**, format **6.2.0**, collection modification **2026-12-23**.
The manifest records its immutable source commit and SHA-256. OWASP references use
the pages' stated 2025 edition plus access date, not an invented revision number.

## Git and concurrent work

Only new files under this review directory are authored. No branch switch, staging,
commit, push or merge is performed. No existing dataset, seeded case, experiment,
database, API, dependency manifest or frontend component is changed. The package does
not import `command_center.api`: that module creates a shared DB-backed app at import.
Tests deny network access and use only SQLite memory for storage compatibility.

Before integrating, coordinate with Antigravity and agree on a branch and ownership
of registry/runner changes. Re-run the source snapshot check after concurrent work;
if it fails, inspect the difference rather than restoring old shared files. The
package remains separate for review because complete multi-turn compatibility would
require changes to files outside the authorized preparation scope.
