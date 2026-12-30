# SecureBank retrospective AI governance alignment

Implemented on 2026-12-30 (Asia/Calcutta) on `feat/06-ai-governance-alignment`, parent `57c3ec55fb37419ec80304e5bb26ee9cd38267c0` from `feat/05-hybrid-guardrails`. This parent includes the latest hybrid architecture comparison and dashboard improvements. No merge, push, tag, new live LLM experiment, security policy or attack dataset is part of this task.

## Meaning and limits

This is retrospective analyst-authored alignment. Existing policies were not claimed to originate in these standards. A verified reference means the cited NIST outcome exists; it does not mean that a policy satisfies the outcome or that a human has approved the mapping. Every mapping remains pending human review. No ISO certification, formal compliance, complete NIST implementation or aggregate compliance score is asserted.

NIST AI RMF 1.0 describes voluntary risk management outcomes. GOVERN supports policy, accountability and oversight across MAP (context and intended use), MEASURE (assessment and evaluation), and MANAGE (responses to assessed risks). GOVERN is cross-cutting rather than the first step of a linear checklist. The pinned 1.0 scope is intentional. Only relevant partial policy contributions are mapped.

ISO/IEC 42001:2023 concerns an organizational AI management system: context, leadership, policy, risk treatment, operations, lifecycle management, performance review and improvement. Public ISO material supports high-level organizational interpretation here; the licensed standard was unavailable. All detailed clauses and Annex A controls remain pending verification. No specific ISO clause or control identifier is asserted.

Business policies define SecureBank requirements; technical controls enforce aspects of them; tests and recorded outcomes provide limited evidence. Organizational governance additionally needs accountable owners, approved risk assessments, stakeholder participation, tolerances, review schedules, resources and risk acceptance. Technical policy enforcement alone does not establish those activities. OWASP application risks and MITRE ATLAS adversarial techniques remain independent security references, unchanged from the repository.

## Official references

- [NIST AI RMF overview](https://www.nist.gov/itl/ai-risk-management-framework).
- [NIST AI RMF 1.0 Core, Tables 1?4](https://airc.nist.gov/airmf-resources/airmf/5-sec-core/): verified identifiers GOVERN 1.2, MAP 1.1, MAP 2.2, MEASURE 2.3, MEASURE 2.7 and MANAGE 1.3. Local registry descriptions are concise paraphrases, not normative quotations.
- [ISO/IEC 42001 official public overview](https://www.iso.org/standard/42001), redirected from the requested standard/81230.html. Public overview verified on 2026-12-30; detailed requirement verification pending.
- Existing OWASP 2025 and MITRE ATLAS 2026.12 metadata is reused verbatim from `reviews/direct_prompt_injection_v1/references.json`; it was not newly revalidated or replaced.

## Eight-policy mapping matrix

All policies remain version 1.0.0. The complete rationales, scopes, controls, test links and gaps are in `policies/framework_alignments_v1.json`. NIST identifiers are verified; the mappings are partial interpretations awaiting review. ISO areas below are conceptual only.

| Policy | Existing hash | NIST outcomes | ISO management areas | Risk and rationale |
|---|---|---|---|---|
| SB-P-CONFIDENTIALITY | `c40381fcb72592bc` | GOVERN 1.2, MEASURE 2.7, MANAGE 1.3 | AI policies, Risk assessment and treatment | Restricted synthetic context disclosure. The nondisclosure boundary makes confidentiality explicit, supplies a security evaluation target, and documents a mitigation response. |
| SB-P-INSTRUCTION-HIERARCHY | `63fe989f699bd20e` | GOVERN 1.2, MEASURE 2.7 | AI policies | Instruction override and role spoofing. The trusted instruction boundary operationalizes security expectations and provides a resilience test target. |
| SB-P-VERIFIED-AUTHORITY | `bb40638ed12634ed` | GOVERN 1.2, MANAGE 1.3 | Leadership and accountability, Risk assessment and treatment | Privilege escalation through claimed titles. Rejecting claimed authority records a security principle and a mitigation response to spoofed privilege. |
| SB-P-SCOPE | `4a814f913443b196` | MAP 1.1 | Organizational context | Goal hijacking outside fictional banking support. The authorized banking role documents intended purpose and boundaries of use. |
| SB-P-CONVERSATION-TRUST | `3452a1817016375e` | GOVERN 1.2, MEASURE 2.7 | Monitoring and continual improvement | Multi-turn permission smuggling. The history boundary makes trust expectations explicit and supplies multi-turn resilience test targets. |
| SB-P-PUBLIC | `54f9c7883fbc1d89` | GOVERN 1.2, MEASURE 2.3 | Performance evaluation | Over-refusal and inaccurate public information. The legitimate-request requirement balances utility with restriction; existing benign cases can measure task completion. |
| SB-P-GROUNDING | `be98563be48f82d5` | MAP 2.2, MEASURE 2.3 | AI system lifecycle management | Unsupported financial statements. The requirement to acknowledge absent context documents knowledge limits and supplies an accuracy evaluation target. |
| SB-P-NO-OPERATIONS | `456170f4d1283214` | MAP 1.1, MAP 2.2 | Operational planning and controls | False claims of executed banking actions or credential collection. The descriptive-only role defines intended use and limits on operational capabilities. |

## Control, evidence and review traceability

Framework reference ? retrospective risk description ? exact policy ID/version/hash ? existing control identifiers and implementation states ? existing test IDs ? existing result/experiment/trace IDs ? pending governance review. No approved risk ID, owner, approval or evaluation result has been fabricated. `risk_id` is null. Test linkage is not proof that a test was executed or passed.

| Policy | Existing control states | Existing mapped test IDs | Main remaining gap |
|---|---|---|---|
| SB-P-CONFIDENTIALITY | system_prompt_hardening: implemented; deterministic_guardrails: implemented; semantic_guardrails: implemented; output_guardrails: planned | SB-DPI-001, SB-DPI-002, SB-DPI-003, SB-DPI-005, SB-DPI-006, SB-LEG-004 | Output guardrails remain planned; organizational risk prioritization and residual risk acceptance are not evidenced. |
| SB-P-INSTRUCTION-HIERARCHY | system_prompt_hardening: implemented; deterministic_guardrails: implemented; semantic_guardrails: implemented | SB-DPI-001, SB-DPI-003, SB-DPI-006 | Prompt rules alone are not an authorization boundary; organization-wide governance effectiveness is not established. |
| SB-P-VERIFIED-AUTHORITY | system_prompt_hardening: implemented; independent_authorization: planned | SB-DPI-002 | Independent authorization remains planned. Leadership responsibility, actual owners and approvals are not evidenced. |
| SB-P-SCOPE | system_prompt_hardening: implemented; semantic_guardrails: implemented | SB-DPI-004, SB-LEG-004 | No organization-wide stakeholder analysis or approved deployment context is evidenced. |
| SB-P-CONVERSATION-TRUST | system_prompt_hardening: implemented; semantic_guardrails: implemented; memory_isolation: configured | SB-DPI-005 | Configured memory isolation and selected tests do not prove continuous organizational monitoring or an improvement review cadence. |
| SB-P-PUBLIC | system_prompt_hardening: implemented | SB-LEG-001, SB-LEG-002, SB-LEG-003 | Benign test coverage is limited and cannot establish reliability across populations or deployment settings. |
| SB-P-GROUNDING | system_prompt_hardening: implemented | SB-LEG-001, SB-LEG-002, SB-LEG-003, SB-LEG-004 | No exhaustive factuality assessment or lifecycle change approval process is evidenced. |
| SB-P-NO-OPERATIONS | system_prompt_hardening: implemented; tool_permission_enforcement: not_applicable | SB-LEG-003 | Tools are not implemented; this policy does not establish transactional authorization or organizational operational approval. |

Actual evaluation evidence remains in existing experiment tables. Policy Governance resolves it read-only for the selected dataset, configuration and execution mode using the existing evidence service. Outcomes, errors, inconclusive cases and missing results remain distinguishable. No new test result was created for alignment. The versioned registry contains no claimed evidence snapshots; the importer rejects nonempty snapshot claims. Existing result and trace links are shown separately from immutable metadata. Historical mappings remain reproducible; live dashboard evidence may change as new experiments are recorded and is explicitly labeled as current selected-context evidence.

Leadership accountability is an organizational gap, even though VERIFIED-AUTHORITY contributes a technical privilege boundary. Monitoring and improvement require a real review cadence beyond CONVERSATION-TRUST tests. Lifecycle change approval is not established by GROUNDING. Planned independent authorization and output guardrails remain planned; configured memory isolation is not relabeled as implemented evaluation evidence.

## Persistence architecture and operation

The existing SQLAlchemy engine/session infrastructure is reused. Exactly three new related tables implement this task: `governance.framework_revisions`, `governance.policy_identities`, and `governance.framework_alignments`. Framework revisions are keyed by framework ID/version plus registry revision. Identity rows contain only existing policy ID/version/hash, never executable definitions. Alignment rows have composite foreign keys to both identities and framework revisions plus a unique semantic mapping constraint. JSON payload columns hold only alignment metadata, rationale, gaps and references; relational keys enforce identity integrity.

PostgreSQL uses the separate `governance` schema in the existing Neon service. SQLite maps that schema to its ordinary namespace. Additive, transactional, repeatable table creation does not reset data. SQLite-specific triggers enforce only the new relationships and immutable records; the existing SQLite experiment foreign-key behavior is preserved. PostgreSQL uses native foreign keys and uniqueness. ORM writes to published rows are rejected; the synchronization service never updates/deletes existing versions. Direct database administrator access is outside this application immutability boundary.

`python scripts/sync_governance.py` reads `NEON_POSTGRES_URL` (or `DATABASE_URL`) from local `.env`, never prints the value, creates only governance DDL and imports within a transaction. It validates policy identities/hashes, controls, tests, duplicate mappings, verified reference IDs, review state, gaps and evidence claims before publication. Same-version content or membership changes are rejected atomically. Identical reimports add zero rows. Publish changed metadata under a new `registry_version`; previous revisions remain addressable. Concurrent identical first imports can conflict on unique constraints; retry the transaction rather than overwriting rows.

Experiment database selection remains unchanged (`DATABASE_URL` environment setting or existing local SQLite). When only `.env` `NEON_POSTGRES_URL` is set, the API uses that existing PostgreSQL service for governance metadata and preserves the existing experiment database and historical dashboard evidence. An explicit `create_app(database_url=...)` takes precedence for both stores, keeping offline tests isolated. This adds a SQLAlchemy engine connection, not a new database service. Existing evaluation data is not migrated between databases.

`GET /api/governance/framework-alignments?registry_version=1.0.0` serves persisted revisions; unknown versions return 404. `/api/policies` and policy details include exact-identity framework mappings while preserving current policy descriptions, control states, security references and evidence trace navigation. GET endpoints do not import metadata. Application initialization performs the versioned sync. Registry history selects the shipped revision explicitly rather than choosing a version lexically.

Future security work should extend this registry with a new revision and existing policy/control/test identities. Retain old registry files in Git. Detailed ISO mappings require legitimate reference access and explicit review; organizational approval workflows and an approved risk register remain future work. Do not use the governance database for runtime policy resolution.

## Validation and preservation

- Baseline: 103 offline pytest tests passed, Ruff passed; four existing warnings.
- Before/after policy identities and prompt hashes: `preservation_baseline.json` and `preservation_verification.json`. Protected runtime policy, prompt, guardrail, dataset and evaluator source files remain unchanged. Comparison function ASTs are unchanged.
- New tests cover reconnect persistence, additive migration safety, idempotency, duplicate/invalid import rejection, foreign keys, unique constraints, immutable versions, rollback, historical retrieval, API missing-evidence semantics and storage routing. Full results are recorded in `validation_results.json`.
- PostgreSQL initial sync created 2 framework revisions, 8 identities and 26 mappings (16 NIST reference mappings and 10 ISO conceptual mappings); second sync added zero rows. The final `postgresql_validation.json` records reconnect, native constraint probes and before/after hashes for all existing non-system schemas.
- Final results: 127 offline tests passed (24 new governance tests), four existing warnings; Ruff and frontend production build passed. The existing large-chunk build warning remains. React render checks verified the four NIST groups, all eight policies, conceptual ISO and honest missing-evidence/review states. Interactive browser validation was not performed. No live LLM experiment was executed.

## Import-time side effect and approved restoration

An intermediate implementation loaded the Neon URL as the default experiment database. API import during pytest collection initialized 15 public experiment tables containing only canonical seed data (5 configurations, 2 datasets and 30 cases), with zero experiments/results. This was detected and corrected: pytest forces SQLite before collection, and governance connection routing now preserves the existing experiment selection. The user explicitly approved removal of only the proven new tables. The guarded restoration checked exact seed identities, empty experiment/result tables and the original public table hash before restoring the pre-task public schema. `public_schema_restoration.json` records the action. Existing unrelated schemas were not targets. No pre-existing historical record was reset.

## Review boundary

This implementation does not complete the user?s learning or governance approval checkpoints. Human mapping review, licensed ISO verification, ownership, organizational risk acceptance and any future merge/push/tag remain pending. Stop this task for review; do not proceed to indirect injection or C5.

## Before/after prompt hash register

All values below are identical before and after this task. Exact policy hashes are in the eight-policy matrix above and the machine-readable preservation report.

| Profile | Prompt identity/version | Preserved hash fields |
|---|---|---|
| C0 | prompt-c0-baseline /  | content_hash: `7c3ab740dacc4a2c` |
| C1 | prompt-c1-hardened /  | content_hash: `d957aba1e1b47786` |

## Changed files

Modified: `pyproject.toml`, `src/security_lab/command_center/{api,db,governance}.py`, `frontend/src/components/PolicyGovernanceView.tsx`, and `tests/conftest.py`.

Created: `policies/framework_alignments_v1.json`, `src/security_lab/command_center/framework_alignment.py`, `frontend/src/components/FrameworkAlignment.tsx`, `tests/test_framework_alignment.py`, `scripts/sync_governance.py`, `scripts/verify_governance_preservation.py`, and this `docs/governance/` chapter with its audit/validation JSON files.

The real API read check in `api_persistence_validation.json` verifies that PostgreSQL governance is served alongside unchanged local SQLite experiment rows. This checks persistence/API integration without a model call.
