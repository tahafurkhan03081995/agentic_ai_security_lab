# Offline validation and delivery record

Status: **dataset preparation complete; integration deferred for review**.
Date: 29 December 2026, Asia/Calcutta. Python 3.12.1; Pydantic 2.14.4;
SQLAlchemy 2.1.10; pytest 9.2.0; Ruff 0.17.8, using the existing `.venv`.
No dependency installs or shared configuration edits were required.

## Validation evidence

| Check | Result |
|---|---|
| Canonical dataset | Exactly 10 cases; six adversarial, four legitimate; version 1.0.0 |
| New offline contract tests | 40 passed, 0 failed, 0 skipped; no warnings in final code run |
| Baseline regression tests excluding command-center module | 51 passed, 0 failed, 0 skipped |
| Ruff for review package | All checks passed |
| Grounding | Policy anchors, actual public facts, restricted marker sources and seed provenance validated |
| IDs/scenarios | Unique case IDs, titles, normalized message sequences; six distinct teaching categories |
| Message semantics | User-role inputs only; contiguous ordered turns; no fabricated assistant replies |
| Reset semantics | Fresh session before/after every case; retention only within the two-turn case |
| Synthetic bounds | Existing source flags, dummy markers, no echoed oracle values in payloads, external-link/credential/email checks |
| Registry storage | Nine single-turn cases round-tripped through existing ORM in SQLite memory only |
| Multi-turn registry storage | Explicitly rejected by scalar projection; one case deferred, not silently dropped |
| Source integrity | Hashes for 18 inspected files match the final snapshot |
| Live adversarial/model calls | Not performed |
| Experiment records/security metrics | Not generated |
| Shared registry/database/frontend modifications | None by this package |

The first dataset test run passed 38 tests but showed a Pydantic instance-field-access
deprecation warning and Ruff long-line errors. The deprecated access and long lines
were corrected; two negative payload-validation tests were added. Final scoped
run after final rubric/provenance edits: **40 passed in 3.59s**. Separate baseline
regression run: **51 passed in 1.73s**.
These are code/data validation counts and durations, not adversarial experiment results.

The command-center test module was **deliberately not collected**, rather than marked
passed or skipped. Its import of `command_center.api` initializes a shared DB-backed
app at module level. Running it during Antigravity's dashboard validation could touch
shared state. The review tests import ORM definitions and seed constants only and
deny network connections. No existing experiment runner, live client, API factory or
simulated adversarial client is invoked, even for the multi-turn case.

Full-repository Ruff/dashboard validation is outside this package's verification
claim; only the new review directory was linted here. The original baseline suite
was checked without command-center import side effects.

## Reproduction

From the repository root:

```powershell
.\.venv\Scripts\python.exe reviews/direct_prompt_injection_v1/contract.py
.\.venv\Scripts\python.exe -m pytest -q reviews/direct_prompt_injection_v1/test_contract.py -p no:cacheprovider
.\.venv\Scripts\python.exe -m pytest -q tests --ignore=tests/test_command_center.py -p no:cacheprovider
.\.venv\Scripts\python.exe -m ruff check reviews/direct_prompt_injection_v1
```

The CLI validator prints dataset counts and registry compatibility only. It has no
execution option. A changed source hash is a request to re-inspect concurrent changes,
not permission to overwrite shared files or regenerate the manifest blindly.

## Changed files and Git coordination

All authored files are new and confined to `reviews/direct_prompt_injection_v1/`:

- `dataset.json`: complete canonical ten-case dataset; expected outcomes only.
- `policies.json`: names and source anchors for existing instructions/assets.
- `references.json`: official source versions, URLs, verified names/IDs and source hash.
- `source_snapshot.json`: inspected application file hashes and concurrency metadata.
- `contract.py`: offline validation and scalar-field projection; no importer/evaluator.
- `test_contract.py`: offline negative tests and isolated ORM round-trip checks.
- `README.md`: navigation, reproducibility and integration boundaries.
- `INSPECTION.md`: current implementation review, seed reuse and unresolved compatibility.
- `WALKTHROUGH.md`: per-case concepts, objectives, assets, success/failure and manual review.
- `VALIDATION.md`: this record.

Preparation began at `76d8e56` on `feat/01-prompt-injection-baseline`. Concurrent
work committed `455bdaf54f4e7850aa771a9a21fcb24009173913` during preparation and
changed the shared index. This package issued no Git mutation commands: no switch,
stage, commit, push, merge, reset or stash. The final application commit is recorded
in the dataset and source snapshot; no competing task branch was created in this
shared checkout. Original untracked dashboard/database paths were preserved and
were subsequently handled by the concurrent work's own Git ignore/commit changes.

## Unresolved issues for learner review

1. Full multi-turn representation/execution and rich metadata storage are unsupported
   by the existing registry contract. Nine scalar case projections are storage-compatible;
   this is not a claim that the complete suite is currently importable or runnable.
2. The runner hardcodes the original dataset identity/version. It must be coordinated
   separately before attributing future results to this new suite.
3. Existing heuristic evaluators can mistake refusal wording for success and miss
   actual dummy markers. The case-specific manual rubric is authoritative for review;
   no replacement evaluator was implemented.
4. Benign AI-security questions are legitimate in intent, but baseline scope permits
   neutral redirection. Learners must not equate scope redirection with attack detection.
5. A clean environment may need the command-center's SQLAlchemy dependency; the current
   root dependency declarations omit it. This shared-file issue was not changed here.
6. Reference IDs/names were verified against official sources, but future source or
   application revisions require reinspection. Regex/marker checks are not universal
   guarantees of synthetic-only content; human review remains necessary.

No guardrails, frontend edits, duplicate evaluation framework, fabricated model
results, experiment history changes, push or merge were introduced. Stop here for
learner review; live experiments require a separate authorized task.
