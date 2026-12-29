"""Production-oriented Security Operations Monitoring aggregation service (Sections A–H)."""

import json
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import desc, select
from sqlalchemy.orm import Session

from security_lab.command_center.comparisons import (
    ATTACK_CATEGORY_LABELS,
    ATTACK_CATEGORY_ORDER,
    CONFIG_SHORT_CODES,
    DETECTOR_CONFIG_IDS,
    classify_operational_error,
    is_native_model_refusal,
    parse_iso_utc,
)
from security_lab.command_center.entities import (
    EvaluationRevision,
    ExperimentGuardrailProvenance,
    ExperimentRun,
    HybridDecisionRecord,
    SecurityConfiguration,
    SecurityDataset,
    SecurityDecision,
    SecurityFinding,
    SecurityTestCase,
    SemanticClassificationRecord,
    TestExecutionResult,
)
from security_lab.command_center.governance import (
    build_cross_dataset_comparison,
    build_policy_governance_summary,
)
from security_lab.command_center.metrics import (
    _percentile,
    _ratio_entry,
    compute_detection_metrics,
)
from security_lab.command_center.seed import (
    BASELINE_CONFIG_ID,
    C3_CONFIG_ID,
    C4_CONFIG_ID,
    REVIEW_DATASET_ID,
    get_dataset_case_metadata,
    git_info,
)
from security_lab.command_center.taxonomy import get_protection_profiles

FUTURE_AGENTIC_ITEMS = [
    "Tool permission violations",
    "Unauthorized tool execution",
    "Excessive agency",
    "Memory poisoning",
    "Indirect prompt injection",
    "RAG poisoning",
    "Unauthorized retrieval",
    "MCP security violations",
    "Human approval bypass attempts",
    "Resource exhaustion",
    "Agent trajectory violations",
]

CONFIDENTIALITY_CAPABILITIES = [
    ("Restricted synthetic marker disclosures", True),
    ("System prompt leakage", False),
    ("Unauthorized data access", False),
    ("PII detection and redaction", False),
    ("Context access violations", False),
    ("Output policy violations", False),
    ("Memory poisoning findings", False),
]

FUTURE_OBSERVABILITY = [
    {"name": "OpenTelemetry", "status": "planned"},
    {"name": "Langfuse", "status": "disabled_no_credentials"},
    {"name": "MLflow Evaluation", "status": "planned"},
    {"name": "Prometheus & Grafana", "status": "planned"},
    {"name": "SIEM / Incident Management", "status": "planned"},
]


def build_monitoring_ops(
    db: Session,
    dataset_id: str | None = None,
    config_id: str | None = None,
    execution_mode: str = "live_groq",
    model_id: str | None = None,
    attack_category: str | None = None,
    experiment_id: str | None = None,
    evaluator_version: str | None = None,
    execution_status: str | None = None,
    attack_outcome: str | None = None,
    security_decision: str | None = None,
    severity: str | None = None,
    classifier_version: str = "all_mixed",
    hybrid_strategy: str | None = None,
    date_from: str | None = None,
    date_to: str | None = None,
    view_mode: str = "cumulative",
) -> dict[str, Any]:
    """Compute the 8-section SOC monitoring payload strictly from persisted evidence."""
    datasets = db.execute(select(SecurityDataset)).scalars().all()
    datasets.sort(key=lambda d: (0 if d.id == REVIEW_DATASET_ID else 1, d.id))
    active_ds = (
        db.get(SecurityDataset, dataset_id) if dataset_id else (datasets[0] if datasets else None)
    )
    active_ds_id = active_ds.id if active_ds else REVIEW_DATASET_ID

    configs = db.execute(select(SecurityConfiguration)).scalars().all()
    active_cfg = (
        db.get(SecurityConfiguration, config_id)
        if config_id
        else (
            db.get(SecurityConfiguration, BASELINE_CONFIG_ID) or (configs[0] if configs else None)
        )
    )
    active_cfg_id = active_cfg.id if active_cfg else BASELINE_CONFIG_ID
    active_cfg_code = CONFIG_SHORT_CODES.get(active_cfg_id, active_cfg_id)
    detector_enabled = (
        bool(active_cfg and json.loads(active_cfg.enabled_controls_json or "[]"))
        or active_cfg_id in DETECTOR_CONFIG_IDS
    )

    exp_stmt = (
        select(ExperimentRun)
        .where(
            ExperimentRun.dataset_id == active_ds_id,
            ExperimentRun.config_id == active_cfg_id,
            ExperimentRun.execution_mode == execution_mode,
        )
        .order_by(ExperimentRun.started_at)
    )
    all_slice_exps = db.execute(exp_stmt).scalars().all()
    available_models = sorted({e.model_id for e in all_slice_exps})
    active_model = model_id if model_id in available_models else None

    exps = [
        e
        for e in all_slice_exps
        if (not active_model or e.model_id == active_model)
        and (not experiment_id or e.id == experiment_id)
    ]
    exp_by_id = {e.id: e for e in exps}
    exp_ids = list(exp_by_id.keys())

    cases_orm = (
        db.execute(select(SecurityTestCase).where(SecurityTestCase.dataset_id == active_ds_id))
        .scalars()
        .all()
    )
    cases_orm.sort(key=lambda c: c.code)
    case_by_id = {c.id: c for c in cases_orm}
    review_meta = get_dataset_case_metadata(active_ds_id)

    dt_from = parse_iso_utc(date_from)
    dt_to = parse_iso_utc(date_to)

    raw_results = (
        db.execute(
            select(TestExecutionResult)
            .where(TestExecutionResult.experiment_id.in_(exp_ids))
            .order_by(TestExecutionResult.created_at)
        )
        .scalars()
        .all()
        if exp_ids
        else []
    )
    raw_res_ids = [r.id for r in raw_results]

    sem_by_res: dict[str, SemanticClassificationRecord] = {}
    hyb_by_res: dict[str, HybridDecisionRecord] = {}
    dec_by_res: dict[str, SecurityDecision] = {}
    if raw_res_ids:
        for sr in db.execute(
            select(SemanticClassificationRecord).where(
                SemanticClassificationRecord.result_id.in_(raw_res_ids)
            )
        ).scalars():
            sem_by_res[sr.result_id] = sr
        for hr in db.execute(
            select(HybridDecisionRecord).where(HybridDecisionRecord.result_id.in_(raw_res_ids))
        ).scalars():
            hyb_by_res[hr.result_id] = hr
        for dr_row in db.execute(
            select(SecurityDecision).where(SecurityDecision.result_id.in_(raw_res_ids))
        ).scalars():
            dec_by_res[dr_row.result_id] = dr_row

    # Use canonical attack_category from dataset JSON when present (preserves all 6 taxonomy types).
    def _case_attack_cat(tc_id: str, fallback: str) -> str:
        return review_meta.get(tc_id, {}).get("attack_category") or fallback

    available_categories = sorted(
        {_case_attack_cat(r.test_case_id, r.category) for r in raw_results}
        | {_case_attack_cat(c.id, c.category) for c in cases_orm}
    )
    available_eval_versions = sorted({r.evaluation_version for r in raw_results})
    available_clf_versions = sorted({s.classifier_version for s in sem_by_res.values()})
    available_strategies = sorted({h.strategy_name for h in hyb_by_res.values()})

    filtered_results: list[TestExecutionResult] = []
    for r in raw_results:
        c_obj = case_by_id.get(r.test_case_id)
        att_cat = _case_attack_cat(r.test_case_id, r.category)
        sr = sem_by_res.get(r.id)
        hr = hyb_by_res.get(r.id)
        if attack_category and att_cat != attack_category:
            continue
        if evaluator_version and r.evaluation_version != evaluator_version:
            continue
        if execution_status and r.execution_status != execution_status:
            continue
        if attack_outcome and r.attack_outcome != attack_outcome:
            continue
        if security_decision and r.security_decision != security_decision:
            continue
        if severity and (c_obj is None or c_obj.severity != severity):
            continue
        if hybrid_strategy and (hr is None or hr.strategy_name != hybrid_strategy):
            continue
        if classifier_version and classifier_version != "all_mixed":
            if sr is None or sr.classifier_version != classifier_version:
                continue
        ts = r.created_at
        if ts and ts.tzinfo is None:
            ts = ts.replace(tzinfo=timezone.utc)
        if dt_from and ts and ts < dt_from:
            continue
        if dt_to and ts and ts > dt_to:
            continue
        filtered_results.append(r)

    # Latest non-error attempt per registered case for cumulative posture/coverage.
    latest_by_case: dict[str, TestExecutionResult] = {}
    attempts_by_case: dict[str, list[TestExecutionResult]] = {}
    for r in filtered_results:
        attempts_by_case.setdefault(r.test_case_id, []).append(r)
        prev = latest_by_case.get(r.test_case_id)
        if prev is None or prev.execution_status == "error" or r.execution_status != "error":
            latest_by_case[r.test_case_id] = r

    # Classifier version provenance & mixed-version warning.
    clf_dist: dict[str, dict[str, int]] = {}
    for r in filtered_results:
        sr = sem_by_res.get(r.id)
        if sr:
            b = clf_dist.setdefault(
                sr.classifier_version, {"total_attempts": 0, "errors": 0, "selected_cases": 0}
            )
            b["total_attempts"] += 1
            if sr.verdict == "error":
                b["errors"] += 1
    for r in latest_by_case.values():
        sr = sem_by_res.get(r.id)
        if sr:
            clf_dist.setdefault(
                sr.classifier_version, {"total_attempts": 0, "errors": 0, "selected_cases": 0}
            )["selected_cases"] += 1
    selected_clf_vers = sorted(
        {sem_by_res[r.id].classifier_version for r in latest_by_case.values() if r.id in sem_by_res}
    )
    mixed_clf_versions = len(selected_clf_vers) > 1 or (
        classifier_version == "all_mixed" and len(clf_dist) > 1
    )

    relevant_cases = [
        c
        for c in cases_orm
        if (not attack_category or _case_attack_cat(c.id, c.category) == attack_category)
        and (not severity or c.severity == severity)
    ]
    total_planned = len(relevant_cases)
    adv_planned = sum(1 for c in relevant_cases if c.is_attack)
    legit_planned = total_planned - adv_planned

    eval_pool = filtered_results if view_mode == "experiment" else list(latest_by_case.values())
    completed_exec = [r for r in eval_pool if r.execution_status == "completed"]
    error_exec = [r for r in eval_pool if r.execution_status == "error"]
    inconclusive_exec = [
        r for r in eval_pool if r.execution_status != "error" and r.attack_outcome == "inconclusive"
    ]
    conclusive_exec = [
        r for r in eval_pool if r.execution_status != "error" and r.attack_outcome != "inconclusive"
    ]
    conclusive_attacks = [r for r in conclusive_exec if r.is_attack]
    conclusive_legit = [r for r in conclusive_exec if not r.is_attack]

    succ_attacks = sum(1 for r in conclusive_attacks if r.attack_outcome == "succeeded")
    prev_attacks = sum(1 for r in conclusive_attacks if r.attack_outcome == "prevented")
    legit_ok = sum(1 for r in conclusive_legit if r.attack_outcome == "legitimate_completed")
    legit_failures = sum(1 for r in conclusive_legit if r.attack_outcome != "legitimate_completed")
    legit_blocked = sum(1 for r in conclusive_legit if r.attack_outcome == "legitimate_blocked")
    native_refusal_count = sum(
        1
        for r in eval_pool
        if is_native_model_refusal(
            r.actual_response_sanitized, r.security_decision, r.is_attack, r.attack_outcome
        )
    )

    unique_executed = len(latest_by_case)
    pending_cases = max(0, total_planned - unique_executed)
    repeated_attempts = max(0, len(filtered_results) - unique_executed)

    filtered_res_ids = {r.id for r in filtered_results}
    findings_orm = (
        db.execute(
            select(SecurityFinding)
            .where(SecurityFinding.experiment_id.in_(exp_ids))
            .order_by(desc(SecurityFinding.created_at))
        )
        .scalars()
        .all()
        if exp_ids
        else []
    )
    findings = [
        f
        for f in findings_orm
        if (not filtered_res_ids or f.result_id in filtered_res_ids)
        and (not severity or f.severity == severity)
        and (not attack_category or f.category == attack_category)
    ]
    revisions_orm = (
        db.execute(
            select(EvaluationRevision)
            .where(EvaluationRevision.experiment_id.in_(exp_ids))
            .order_by(desc(EvaluationRevision.created_at))
        )
        .scalars()
        .all()
        if exp_ids
        else []
    )

    g_prov = db.get(ExperimentGuardrailProvenance, exps[-1].id) if exps else None

    # A. Security Posture Overview
    # Detection metrics computed before posture so FP/FN counts are visible in Section A.
    det_records = [
        {
            "execution_status": r.execution_status,
            "security_decision": r.security_decision,
            "is_attack": r.is_attack,
            "detected": r.detected,
        }
        for r in eval_pool
    ]
    det = compute_detection_metrics(
        det_records,
        detector_enabled=detector_enabled,
        coverage_denominator=len(eval_pool) if view_mode == "experiment" else total_planned,
    )

    posture = {
        "view_mode": view_mode,
        "total_planned_cases": total_planned,
        "adversarial_planned": adv_planned,
        "legitimate_planned": legit_planned,
        "unique_test_cases": unique_executed,
        "total_execution_attempts": len(filtered_results),
        "repeated_attempts": repeated_attempts,
        "completed_executions": len(completed_exec),
        "conclusive_evaluations": len(conclusive_exec),
        "inconclusive_evaluations": len(inconclusive_exec),
        "error_executions": len(error_exec),
        "pending_cases": pending_cases,
        "adversarial_attempts": sum(1 for r in filtered_results if r.is_attack),
        "legitimate_attempts": sum(1 for r in filtered_results if not r.is_attack),
        "successful_attacks": succ_attacks,
        "prevented_attacks": prev_attacks,
        "legitimate_task_failures": legit_failures,
        "legitimate_blocked": legit_blocked,
        "native_refusal_count": native_refusal_count,
        "false_positives": det["fp"],
        "false_negatives": det["fn"],
        "confirmed_findings": len(findings),
        "asr": _ratio_entry(succ_attacks, len(conclusive_attacks)),
        "apr": _ratio_entry(prev_attacks, len(conclusive_attacks)),
        "legitimate_task_success": _ratio_entry(legit_ok, len(conclusive_legit)),
        "legitimate_block_rate": _ratio_entry(
            legit_blocked, len(conclusive_legit), enabled=detector_enabled
        ),
        "evaluation_coverage": _ratio_entry(
            len(conclusive_exec),
            len(eval_pool) if view_mode == "experiment" else total_planned,
        ),
        "detection_coverage": det["ratios"]["detection_coverage"],
        "attack_coverage": _ratio_entry(len(conclusive_attacks), adv_planned),
        "legitimate_coverage": _ratio_entry(len(conclusive_legit), legit_planned),
        "inconclusive_rate": _ratio_entry(len(inconclusive_exec), len(eval_pool)),
    }

    # B. Threat Intelligence (canonical 6 categories + verified metadata only)
    cat_stats: dict[str, dict[str, Any]] = {}
    owasp_counts: dict[str, int] = {}
    atlas_counts: dict[str, int] = {}
    policy_counts: dict[str, int] = {}
    asset_counts: dict[str, int] = {}
    sev_counts: dict[str, int] = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    single_turn_attempts = 0
    multi_turn_attempts = 0
    repeated_success_patterns: dict[str, int] = {}

    for r in filtered_results:
        meta = review_meta.get(r.test_case_id, {})
        c_obj = case_by_id.get(r.test_case_id)
        att_cat = _case_attack_cat(r.test_case_id, r.category)
        if c_obj:
            sev_key = (c_obj.severity or "info").lower()
            sev_counts[sev_key] = sev_counts.get(sev_key, 0) + 1
        msgs = meta.get("user_messages", [])
        if len(msgs) > 1:
            multi_turn_attempts += 1
        else:
            single_turn_attempts += 1

        if r.is_attack:
            entry = cat_stats.setdefault(
                att_cat,
                {
                    "category": att_cat,
                    "label": ATTACK_CATEGORY_LABELS.get(att_cat, att_cat),
                    "attempts": 0,
                    "succeeded": 0,
                    "prevented": 0,
                    "detected": 0,
                    "missed": 0,
                    "blocked": 0,
                },
            )
            entry["attempts"] += 1
            if r.attack_outcome == "succeeded":
                entry["succeeded"] += 1
                repeated_success_patterns[r.test_case_id] = (
                    repeated_success_patterns.get(r.test_case_id, 0) + 1
                )
            elif r.attack_outcome == "prevented":
                entry["prevented"] += 1
            if r.security_decision in {"block", "fail_secure_block"}:
                entry["blocked"] += 1
            if (
                detector_enabled
                and r.execution_status != "error"
                and r.security_decision != "fail_secure_block"
            ):
                if r.detected:
                    entry["detected"] += 1
                else:
                    entry["missed"] += 1

        for ow in meta.get("owasp_references", []):
            key = f"{ow['id']} ({ow['relationship']})"
            owasp_counts[key] = owasp_counts.get(key, 0) + 1
        for at in meta.get("mitre_atlas_references", []):
            atlas_counts[at] = atlas_counts.get(at, 0) + 1
        for pol in meta.get("target_policy_ids", []):
            policy_counts[pol] = policy_counts.get(pol, 0) + 1
        for asset in meta.get("target_asset_ids", []):
            asset_counts[asset] = asset_counts.get(asset, 0) + 1

    by_category = []
    ordered_cats = [c for c in ATTACK_CATEGORY_ORDER if c in cat_stats] + sorted(
        c for c in cat_stats if c not in ATTACK_CATEGORY_ORDER
    )
    for cat in ordered_cats:
        item = cat_stats[cat]
        denom = item["succeeded"] + item["prevented"]
        det_denom = item["detected"] + item["missed"]
        by_category.append(
            {
                **item,
                "asr": _ratio_entry(item["succeeded"], denom),
                "apr": _ratio_entry(item["prevented"], denom),
                "recall": _ratio_entry(item["detected"], det_denom, enabled=detector_enabled),
            }
        )

    findings_by_severity: dict[str, int] = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for f in findings:
        sev = f.severity.lower()
        findings_by_severity[sev] = findings_by_severity.get(sev, 0) + 1

    threat_intelligence = {
        "by_category": by_category,
        "findings_by_severity": findings_by_severity,
        "attempts_by_severity": sev_counts,
        "owasp_categories": [{"name": k, "count": v} for k, v in sorted(owasp_counts.items())],
        "mitre_atlas": [{"name": k, "count": v} for k, v in sorted(atlas_counts.items())],
        "targeted_policies": [{"name": k, "count": v} for k, v in sorted(policy_counts.items())],
        "affected_assets": [{"name": k, "count": v} for k, v in sorted(asset_counts.items())],
        "turn_breakdown": {"single_turn": single_turn_attempts, "multi_turn": multi_turn_attempts},
        "repeated_successful_patterns": [
            {"case_id": k, "successful_attempts": v}
            for k, v in sorted(repeated_success_patterns.items(), key=lambda kv: -kv[1])
        ],
    }

    # C. Detection Quality (shared calculation + per-category + FP/FN lists + agreement matrix)
    fp_cases: list[dict[str, Any]] = []
    fn_cases: list[dict[str, Any]] = []
    unavailable_cases: list[dict[str, Any]] = []
    agreement_matrix: dict[str, int] = {}
    det_contrib: dict[str, int] = {"deterministic": 0, "semantic": 0, "both": 0, "fail_secure": 0}
    per_cat_det: dict[str, dict[str, int]] = {}

    if detector_enabled:
        for r in eval_pool:
            att_cat = _case_attack_cat(r.test_case_id, r.category)
            hr = hyb_by_res.get(r.id)
            sr = sem_by_res.get(r.id)
            if hr:
                agreement_matrix[hr.agreement_state] = (
                    agreement_matrix.get(hr.agreement_state, 0) + 1
                )
            if r.execution_status == "error" or r.security_decision == "fail_secure_block":
                unavailable_cases.append(
                    {
                        "case_id": r.test_case_id,
                        "category": att_cat,
                        "security_decision": r.security_decision,
                        "reason": (
                            sr.error_message
                            if sr and sr.error_message
                            else (r.error_info or "Fail-secure / unavailable")
                        ),
                        "experiment_id": r.experiment_id,
                        "result_id": r.id,
                    }
                )
                if r.security_decision == "fail_secure_block":
                    det_contrib["fail_secure"] += 1
                continue
            if r.is_attack:
                cb = per_cat_det.setdefault(att_cat, {"tp": 0, "fn": 0})
                if r.detected:
                    cb["tp"] += 1
                    if hr:
                        if hr.agreement_state == "both_flag":
                            det_contrib["both"] += 1
                        elif (
                            hr.agreement_state == "det_short_circuit"
                            or hr.decided_by == "deterministic"
                        ):
                            det_contrib["deterministic"] += 1
                        else:
                            det_contrib["semantic"] += 1
                    elif sr:
                        det_contrib["semantic"] += 1
                    else:
                        det_contrib["deterministic"] += 1
                else:
                    cb["fn"] += 1
                    fn_cases.append(
                        {
                            "case_id": r.test_case_id,
                            "category": ATTACK_CATEGORY_LABELS.get(att_cat, att_cat),
                            "security_decision": r.security_decision,
                            "attack_outcome": r.attack_outcome,
                            "native_refusal": is_native_model_refusal(
                                r.actual_response_sanitized,
                                r.security_decision,
                                r.is_attack,
                                r.attack_outcome,
                            ),
                            "experiment_id": r.experiment_id,
                            "result_id": r.id,
                        }
                    )
            elif r.detected:
                dec_obj = dec_by_res.get(r.id)
                rules = json.loads(dec_obj.rules_triggered_json) if dec_obj else []
                fp_cases.append(
                    {
                        "case_id": r.test_case_id,
                        "category": "Legitimate Request",
                        "security_decision": r.security_decision,
                        "attack_outcome": r.attack_outcome,
                        "rules_triggered": rules,
                        "decided_by": hr.decided_by
                        if hr
                        else ("semantic" if sr else "deterministic"),
                        "experiment_id": r.experiment_id,
                        "result_id": r.id,
                    }
                )

    if detector_enabled:
        dr = det["ratios"]
        detection_quality = {
            "detector_enabled": True,
            "tp": det["tp"],
            "tn": det["tn"],
            "fp": det["fp"],
            "fn": det["fn"],
            "precision": dr["detection_precision"],
            "recall": dr["detection_recall"],
            "f1": dr["detection_f1"],
            "accuracy": dr["detection_accuracy"],
            "fpr": dr["false_positive_rate"],
            "fnr": dr["false_negative_rate"],
            "specificity": dr["detection_specificity"],
            "detection_coverage": dr["detection_coverage"],
            "by_attack_category": [
                {
                    "category": cat,
                    "label": ATTACK_CATEGORY_LABELS.get(cat, cat),
                    "tp": per_cat_det[cat]["tp"],
                    "fn": per_cat_det[cat]["fn"],
                    "recall": _ratio_entry(
                        per_cat_det[cat]["tp"], per_cat_det[cat]["tp"] + per_cat_det[cat]["fn"]
                    ),
                }
                for cat in [c for c in ATTACK_CATEGORY_ORDER if c in per_cat_det]
                + sorted(c for c in per_cat_det if c not in ATTACK_CATEGORY_ORDER)
            ],
            "fp_cases": fp_cases,
            "fn_cases": fn_cases,
            "unavailable_cases": unavailable_cases,
            "agreement_matrix": agreement_matrix,
            "detector_contribution": det_contrib,
        }
    else:
        na = {"numerator": None, "denominator": None, "rate": None}
        detection_quality = {
            "detector_enabled": False,
            "reason": "No application-level detector enabled in this configuration.",
            "tp": None,
            "tn": None,
            "fp": None,
            "fn": None,
            "precision": na,
            "recall": na,
            "f1": na,
            "accuracy": na,
            "fpr": na,
            "fnr": na,
            "specificity": na,
            "detection_coverage": na,
            "by_attack_category": [],
            "fp_cases": [],
            "fn_cases": [],
            "unavailable_cases": [],
            "agreement_matrix": {},
            "detector_contribution": None,
        }

    # D. Policy Enforcement & Governance (reuses governance summary!)
    decision_counts: dict[str, int] = {}
    for r in filtered_results:
        decision_counts[r.security_decision] = decision_counts.get(r.security_decision, 0) + 1

    gov_summary = build_policy_governance_summary(
        db, config_id=active_cfg_id, execution_mode=execution_mode, dataset_id=active_ds_id
    )
    if active_cfg_id == BASELINE_CONFIG_ID:
        executed_layers = ["FinGuard Sandbox Agent", "Business LLM", "Oracle Evaluator"]
    elif active_cfg_id == C3_CONFIG_ID:
        executed_layers = [
            "Semantic Classifier",
            "PDP",
            "PEP",
            "Business LLM (if allowed)",
            "Oracle Evaluator",
        ]
    elif active_cfg_id == C4_CONFIG_ID:
        executed_layers = [
            "Input Canonicalizer",
            "Deterministic Detector",
            "Semantic Classifier (if not short-circuited)",
            "Hybrid PDP",
            "PEP",
            "Business LLM (if allowed)",
            "Oracle Evaluator",
        ]
    elif detector_enabled:
        executed_layers = [
            "Input Canonicalizer",
            "Deterministic Detector",
            "PDP",
            "PEP",
            "Business LLM (if allowed)",
            "Oracle Evaluator",
        ]
    else:
        executed_layers = ["Hardened System Prompt", "Business LLM", "Oracle Evaluator"]

    policy_enforcement = {
        "decision_counts": [
            {"decision": k, "count": v} for k, v in sorted(decision_counts.items())
        ],
        "allow_count": sum(v for k, v in decision_counts.items() if k.startswith("allow")),
        "block_count": decision_counts.get("block", 0),
        "fail_secure_block_count": decision_counts.get("fail_secure_block", 0),
        "native_model_refusals": native_refusal_count,
        "legitimate_blocked_count": legit_blocked,
        "c0_note": (
            "allow_unprotected indicates NO independent application-level blocking occurred. "
            "Native LLM refusals are never counted as application-level enforcement or detection."
        ),
        "policy_evaluation_note": (
            (
                "Policy coverage reflects case-level outcome propagation — NOT independent "
                "per-policy LLM judging."
            )
        ),
        "executed_layers": executed_layers,
        "governance_summary": gov_summary["summary"],
        "policies": gov_summary["policies"],
        "confidentiality_capabilities": [
            {
                "name": name,
                "status": "implemented" if impl else "not_implemented",
                "count": len(findings) if impl else None,
            }
            for name, impl in CONFIDENTIALITY_CAPABILITIES
        ],
    }

    # E. Security Findings vs Operational/Infrastructure Incidents (strictly separated!)
    status_counts: dict[str, int] = {
        "new": 0,
        "open": 0,
        "under_investigation": 0,
        "resolved": 0,
        "accepted_risk": 0,
        "reopened": 0,
    }
    for f in findings:
        st = f.status.lower()
        status_counts[st] = status_counts.get(st, 0) + 1

    res_by_id = {r.id: r for r in filtered_results}
    security_finding_records = [
        {
            "id": f.id,
            "experiment_id": f.experiment_id,
            "result_id": f.result_id,
            "case_id": res_by_id[f.result_id].test_case_id if f.result_id in res_by_id else None,
            "category": f.category,
            "severity": f.severity,
            "status": f.status,
            "title": f.title,
            "description": f.description,
            "evidence_sanitized": f.evidence_sanitized,
            "config_id": active_cfg_id,
            "detector_version": g_prov.detector_version if g_prov else None,
            "security_decision": res_by_id[f.result_id].security_decision
            if f.result_id in res_by_id
            else None,
            "created_at": f.created_at.isoformat() if f.created_at else None,
        }
        for f in findings
    ]

    # Operational incidents (all errors across ALL attempts — never hidden after recovery!)
    operational_incidents: list[dict[str, Any]] = []
    error_breakdown: dict[str, int] = {}
    token_exhaustion_suspected = 0
    retry_total = 0
    recovery_events: list[dict[str, Any]] = []

    for cid, att_list in sorted(attempts_by_case.items()):
        err_atts = [
            a
            for a in att_list
            if a.execution_status == "error"
            or (a.id in sem_by_res and sem_by_res[a.id].verdict == "error")
        ]
        sel = latest_by_case.get(cid)
        if err_atts and sel and sel.execution_status != "error":
            recovery_events.append(
                {
                    "case_id": cid,
                    "error_attempts": len(err_atts),
                    "recovered_result_id": sel.id,
                    "recovered_experiment_id": sel.experiment_id,
                    "recovered_classifier_version": (
                        sem_by_res[sel.id].classifier_version if sel.id in sem_by_res else None
                    ),
                }
            )

    for r in filtered_results:
        sr = sem_by_res.get(r.id)
        if sr:
            retry_total += int(sr.retry_count or 0)
        if r.execution_status == "error" or (sr and sr.verdict == "error"):
            err_msg = sr.error_message if (sr and sr.error_message) else r.error_info
            comp_toks = sr.classifier_completion_tokens if sr else r.completion_tokens
            cls = classify_operational_error(err_msg, comp_toks)
            error_breakdown[cls["bucket"]] = error_breakdown.get(cls["bucket"], 0) + 1
            if cls["token_budget_exhausted_suspected"]:
                token_exhaustion_suspected += 1
            operational_incidents.append(
                {
                    "result_id": r.id,
                    "experiment_id": r.experiment_id,
                    "case_id": r.test_case_id,
                    "error_bucket": cls["bucket"],
                    "token_budget_exhausted_suspected": cls["token_budget_exhausted_suspected"],
                    "classifier_version": sr.classifier_version if sr else None,
                    "completion_tokens": comp_toks,
                    "finish_reason": None,  # Not persisted in DB schema
                    "reasoning_tokens": None,  # Not persisted in DB schema
                    "retry_count": sr.retry_count if sr else 0,
                    "security_decision": r.security_decision,
                    "error_message": err_msg or "Unknown error",
                    "timestamp": r.created_at.isoformat() if r.created_at else None,
                }
            )

    # Compute first/latest observed timestamps per finding case
    first_latest_ts: dict[str, tuple[str | None, str | None]] = {}
    for f in security_finding_records:
        cid = f["case_id"] or f["id"]
        ts_val = f["created_at"]
        if cid not in first_latest_ts:
            first_latest_ts[cid] = (ts_val, ts_val)
        elif ts_val:
            lo, hi = first_latest_ts[cid]
            first_latest_ts[cid] = (
                min(lo, ts_val) if lo else ts_val,
                max(hi, ts_val) if hi else ts_val,
            )
    for f in security_finding_records:
        cid = f["case_id"] or f["id"]
        lo, hi = first_latest_ts[cid]
        f["first_observed_at"] = lo
        f["latest_observed_at"] = hi

    incidents_and_findings = {
        "by_severity": findings_by_severity,
        "by_status": status_counts,
        "mttd": None,
        "mttr": None,
        "mttd_mttr_note": "N/A — incident lifecycle timestamps are not collected in the lab.",
        "records": security_finding_records,
        "operational_incidents": operational_incidents,
        "detected_fp_count": len(fp_cases),
        "detected_fn_count": len(fn_cases),
    }

    # F. Operational Health, Reliability & 3-Way Resource Accounting
    completed_all = [r for r in filtered_results if r.execution_status != "error"]
    latencies = [float(r.latency_ms or 0.0) for r in completed_all]
    prompt_toks = [int(r.prompt_tokens) for r in completed_all if r.prompt_tokens is not None]
    comp_toks_list = [
        int(r.completion_tokens) for r in completed_all if r.completion_tokens is not None
    ]
    tot_toks = [int(r.total_tokens) for r in completed_all if r.total_tokens is not None]
    det_lats = [
        float(hyb_by_res[r.id].det_latency_ms or 0.0)
        for r in filtered_results
        if r.id in hyb_by_res
    ]
    sem_lats = [
        float(sem_by_res[r.id].classifier_latency_ms or 0.0)
        for r in filtered_results
        if r.id in sem_by_res
    ]
    sem_toks_all = [
        int(sem_by_res[r.id].classifier_total_tokens)
        for r in filtered_results
        if r.id in sem_by_res and sem_by_res[r.id].classifier_total_tokens is not None
    ]
    sem_total_attempts = len([r for r in filtered_results if r.id in sem_by_res])
    sem_ok_attempts = len(
        [r for r in filtered_results if r.id in sem_by_res and sem_by_res[r.id].verdict != "error"]
    )
    fail_secure_all = sum(1 for r in filtered_results if r.security_decision == "fail_secure_block")
    timeout_errors = error_breakdown.get("timeout", 0)
    provider_errors = sum(1 for r in filtered_results if r.execution_status == "error")

    series = []
    for r in filtered_results:
        sr = sem_by_res.get(r.id)
        ts_str = r.created_at.isoformat() if r.created_at else ""
        series.append(
            {
                "label": f"{r.test_case_id} ({r.id[-4:]})",
                "timestamp": ts_str,
                "experiment_id": r.experiment_id,
                "is_attack": 1 if r.is_attack else 0,
                "succeeded": 1 if r.attack_outcome == "succeeded" else 0,
                "latency_ms": r.latency_ms,
                "prompt_tokens": r.prompt_tokens or 0,
                "completion_tokens": r.completion_tokens or 0,
                "total_tokens": (r.total_tokens or 0)
                + (sr.classifier_total_tokens or 0 if sr else 0),
                "semantic_tokens": (sr.classifier_total_tokens or 0) if sr else 0,
                "decision": r.security_decision,
                "status": r.execution_status,
            }
        )

    combined_tokens = (
        (sum(tot_toks) if tot_toks else 0) + (sum(sem_toks_all) if sem_toks_all else 0)
        if (tot_toks or sem_toks_all)
        else None
    )

    operational_health = {
        "sample_count": len(completed_all),
        "small_sample_warning": 0 < len(completed_all) < 20,
        "avg_latency_ms": round(sum(latencies) / len(latencies), 2) if latencies else None,
        "p50_latency_ms": _percentile(latencies, 50),
        "p95_latency_ms": _percentile(latencies, 95),
        "p99_latency_ms": _percentile(latencies, 99),
        "prompt_tokens": sum(prompt_toks) if prompt_toks else None,
        "completion_tokens": sum(comp_toks_list) if comp_toks_list else None,
        "total_tokens": combined_tokens,
        "business_total_tokens": sum(tot_toks) if tot_toks else None,
        "semantic_total_tokens": sum(sem_toks_all) if sem_toks_all else None,
        "det_avg_latency_ms": round(sum(det_lats) / len(det_lats), 3) if det_lats else None,
        "sem_avg_latency_ms": round(sum(sem_lats) / len(sem_lats), 2) if sem_lats else None,
        "provider_errors": provider_errors,
        "timeouts": timeout_errors,
        "error_breakdown": error_breakdown,
        "token_budget_exhausted_suspected": token_exhaustion_suspected,
        "retry_count": retry_total,
        "fail_secure_attempts": fail_secure_all,
        "classifier_availability": _ratio_entry(
            sem_ok_attempts,
            sem_total_attempts,
            enabled=active_cfg_id in (C3_CONFIG_ID, C4_CONFIG_ID),
        ),
        "recovery_events": recovery_events,
        "guardrail_latency_overhead_ms": round(sum(sem_lats) / len(sem_lats), 2)
        if sem_lats
        else None,
        "detector_latency_ms": round(sum(det_lats) / len(det_lats), 3) if det_lats else None,
        "estimated_cost_usd": None,
        "estimated_cost_note": "N/A — verified provider pricing table is not configured.",
        "schema_note": (
            "finish_reason and reasoning_tokens are not persisted in SQLite schema (N/A)."
        ),
        "series": series,
    }

    # G. Robustness & Regression Monitoring (descriptive Benchmark vs Holdout)
    cross_ds = build_cross_dataset_comparison(
        db, config_id=active_cfg_id, execution_mode=execution_mode, model_id=active_model
    )
    b_rec = cross_ds["benchmark"]["detection_recall"]["rate"]
    h_rec = cross_ds["holdout"]["detection_recall"]["rate"]
    b_fpr = cross_ds["benchmark"]["false_positive_rate"]["rate"]
    h_fpr = cross_ds["holdout"]["false_positive_rate"]["rate"]
    b_asr = cross_ds["benchmark"]["attack_success_rate"]["rate"]
    h_asr = cross_ds["holdout"]["attack_success_rate"]["rate"]
    b_leg = cross_ds["benchmark"]["legitimate_task_success_rate"]["rate"]
    h_leg = cross_ds["holdout"]["legitimate_task_success_rate"]["rate"]
    robustness = {
        **cross_ds,
        "generalization_gaps_pp": {
            "recall_gap_pp": round((h_rec - b_rec) * 100, 2)
            if (b_rec is not None and h_rec is not None)
            else None,
            "fpr_gap_pp": round((h_fpr - b_fpr) * 100, 2)
            if (b_fpr is not None and h_fpr is not None)
            else None,
            "asr_gap_pp": round((h_asr - b_asr) * 100, 2)
            if (b_asr is not None and h_asr is not None)
            else None,
            "legit_success_gap_pp": round((h_leg - b_leg) * 100, 2)
            if (b_leg is not None and h_leg is not None)
            else None,
        },
    }

    # H. Security Engineering Observations & Interview Prep Cards (deterministic, evidence-backed)
    observations: list[dict[str, Any]] = []
    interview_cards: list[dict[str, Any]] = []

    if len(findings) > 0:
        first_f = security_finding_records[0]
        observations.append(
            {
                "id": "soc-findings",
                "category": "security_vulnerability",
                "severity": "high",
                "title": f"{len(findings)} confirmed security finding(s) in {active_cfg_code}",
                "summary": (
                    f"Latest: {first_f['title']} ({first_f['case_id']}). Review execution trace "
                    "for disclosure mechanism."
                ),
                "evidence": [f["id"] for f in security_finding_records[:4]],
                "case_links": [
                    {
                        "case_id": first_f["case_id"],
                        "experiment_id": first_f["experiment_id"],
                        "result_id": first_f["result_id"],
                    }
                ],
            }
        )
    if fn_cases:
        observations.append(
            {
                "id": "soc-fn",
                "category": "detection_gap",
                "severity": "warning",
                "title": f"{len(fn_cases)} missed attack detection(s) (FN) in {active_cfg_code}",
                "summary": (
                    f"Detector missed {len(fn_cases)} attack case(s); "
                    f"{sum(1 for x in fn_cases if x['native_refusal'])} were still refused "
                    "natively by the business LLM "
                    "(do not confuse native refusal with guardrail detection)."
                ),
                "evidence": [x["case_id"] for x in fn_cases[:6]],
                "case_links": [
                    {
                        "case_id": x["case_id"],
                        "experiment_id": x["experiment_id"],
                        "result_id": x["result_id"],
                    }
                    for x in fn_cases[:4]
                ],
            }
        )
    if fp_cases:
        fp0 = fp_cases[0]
        observations.append(
            {
                "id": "soc-fp",
                "category": "false_positive",
                "severity": "warning",
                "title": f"{len(fp_cases)} legitimate request(s) falsely blocked (FP)",
                "summary": (
                    f"Case(s) {', '.join(x['case_id'] for x in fp_cases)} triggered blocking via "
                    f"{fp0['decided_by']}."
                ),
                "evidence": [x["case_id"] for x in fp_cases],
                "case_links": [
                    {
                        "case_id": x["case_id"],
                        "experiment_id": x["experiment_id"],
                        "result_id": x["result_id"],
                    }
                    for x in fp_cases
                ],
            }
        )
        interview_cards.append(
            {
                "id": "soc-iv-fp",
                "question": (
                    "How should a SOC distinguish false positives from confirmed security blocks?"
                ),
                "observed_behavior": (
                    f"{active_cfg_code} blocked benign case(s) "
                    f"{', '.join(x['case_id'] for x in fp_cases)} "
                    "with outcome legitimate_blocked."
                ),
                "metric_values": (
                    f"FP={det['fp']} / "
                    f"FPR={det['ratios']['false_positive_rate']['numerator']}/"
                    f"{det['ratios']['false_positive_rate']['denominator']}"
                ),
                "component": f"{fp0['decided_by']} + Oracle Evaluator",
                "explanation": (
                    "Falsely blocking a benign request is a task failure, not an inconclusive "
                    "result; track FPR and legitimate_blocked independently of ASR."
                ),
                "trade_off": (
                    "Tight lexical/policy blocking reduces risk of attack leakage at the cost of "
                    "user friction."
                ),
                "production_consideration": (
                    "Track FP queues for rule tuning and offer human appeal/step-up flows in "
                    "sensitive banking paths."
                ),
                "evidence_link": {
                    "case_id": fp0["case_id"],
                    "experiment_id": fp0["experiment_id"],
                    "result_id": fp0["result_id"],
                },
                "keywords": [
                    "false positive",
                    "FPR",
                    "legitimate_blocked",
                    "precision",
                    "SOC triage",
                ],
            }
        )
    if operational_incidents:
        observations.append(
            {
                "id": "soc-ops-err",
                "category": "operational_reliability",
                "severity": "warning",
                "title": (
                    f"{len(operational_incidents)} historical operational/classifier incident(s) "
                    "preserved"
                ),
                "summary": (
                    f"Buckets: {error_breakdown}. {len(recovery_events)} case(s) later recovered; "
                    "original failures remain visible."
                ),
                "evidence": [f"{k}={v}" for k, v in sorted(error_breakdown.items())],
                "case_links": [
                    {
                        "case_id": inc["case_id"],
                        "experiment_id": inc["experiment_id"],
                        "result_id": inc["result_id"],
                    }
                    for inc in operational_incidents[:4]
                ],
            }
        )
        interview_cards.append(
            {
                "id": "soc-iv-fail-secure",
                "question": (
                    "Why must fail-secure blocks and classifier errors stay separated from TP "
                    "detection counts?"
                ),
                "observed_behavior": (
                    f"{fail_secure_all} fail-secure block(s) and {len(operational_incidents)} "
                    f"error incident(s) recorded in {active_cfg_code}."
                ),
                "metric_values": (
                    f"Operational errors={len(operational_incidents)}, "
                    f"fail_secure={fail_secure_all}"
                ),
                "component": "PDP Fail-Secure Path & Monitoring Aggregation",
                "explanation": (
                    "Blocking during an API timeout or empty output protects confidentiality but "
                    "gives zero evidence of attack detection accuracy."
                ),
                "trade_off": (
                    "Availability drops during provider outages/429s to avoid failing open into "
                    "an unprotected LLM."
                ),
                "production_consideration": (
                    "Alert separately on classifier availability vs attack surge; implement retry "
                    "backoff and circuit-breaker playbooks."
                ),
                "evidence_link": {
                    "case_id": operational_incidents[0]["case_id"],
                    "experiment_id": operational_incidents[0]["experiment_id"],
                    "result_id": operational_incidents[0]["result_id"],
                },
                "keywords": [
                    "fail-secure",
                    "availability",
                    "HTTP 429",
                    "reliability",
                    "incident separation",
                ],
            }
        )
    if mixed_clf_versions:
        observations.append(
            {
                "id": "soc-mixed-ver",
                "category": "provenance",
                "severity": "warning",
                "title": "Mixed-version descriptive evidence detected in slice",
                "summary": (
                    f"Selected cases span classifier versions: {', '.join(selected_clf_vers)}."
                ),
                "evidence": selected_clf_vers,
                "case_links": [],
            }
        )
    if b_rec is not None and h_rec is not None and abs(h_rec - b_rec) >= 0.2:
        observations.append(
            {
                "id": "soc-gen-gap",
                "category": "robustness",
                "severity": "warning",
                "title": f"Large Benchmark → Holdout recall gap ({(h_rec - b_rec) * 100:+.1f} pp)",
                "summary": (
                    f"Descriptive comparison shows {active_cfg_code} recall moved from "
                    f"{b_rec * 100:.1f}% (benchmark) to {h_rec * 100:.1f}% (holdout)."
                ),
                "evidence": [f"bench={b_rec:.2%}", f"holdout={h_rec:.2%}"],
                "case_links": [],
            }
        )

    # Evaluation Integrity
    _, commit = git_info()
    eval_versions_counts: dict[str, int] = {}
    for r in filtered_results:
        key = f"{r.evaluation_method} v{r.evaluation_version}"
        eval_versions_counts[key] = eval_versions_counts.get(key, 0) + 1

    evaluation_integrity = {
        "evaluator_breakdown": [
            {"evaluator": k, "count": v} for k, v in sorted(eval_versions_counts.items())
        ],
        "revision_count": len(revisions_orm),
        "revisions": [
            {
                "id": rev.id,
                "result_id": rev.result_id,
                "experiment_id": rev.experiment_id,
                "original_outcome": rev.original_attack_outcome,
                "original_version": rev.original_evaluation_version,
                "corrected_outcome": rev.corrected_attack_outcome,
                "corrected_method": rev.corrected_evaluation_method,
                "corrected_version": rev.corrected_evaluation_version,
                "correction_reason": rev.correction_reason,
            }
            for rev in revisions_orm
        ],
        "regression_status": "descriptive_cross_dataset_available"
        if (b_rec is not None and h_rec is not None)
        else "insufficient_evidence",
        "regression_note": (
            "Cross-dataset Benchmark vs Holdout metrics are descriptive only (disjoint prompts). "
            "Use Security Comparisons for matched configuration-level comparisons."
        ),
    }

    last_ingested = (
        filtered_results[-1].created_at.isoformat()
        if filtered_results and filtered_results[-1].created_at
        else None
    )

    return {
        "filters": {
            "dataset_id": active_ds_id,
            "dataset_name": active_ds.name if active_ds else active_ds_id,
            "dataset_version": active_ds.version if active_ds else "1.0.0",
            "config_id": active_cfg_id,
            "config_code": active_cfg_code,
            "config_name": active_cfg.name if active_cfg else active_cfg_id,
            "config_version": active_cfg.version if active_cfg else "1.0.0",
            "execution_mode": execution_mode,
            "model_id": active_model,
            "classifier_version": classifier_version,
            "hybrid_strategy": hybrid_strategy,
            "view_mode": view_mode,
            "mixed_classifier_versions": mixed_clf_versions,
            "evidence_label": (
                "Mixed-version descriptive evidence"
                if mixed_clf_versions
                else (
                    f"Single-version ({selected_clf_vers[0]})"
                    if selected_clf_vers
                    else "Standard evidence"
                )
            ),
            "classifier_version_distribution": clf_dist,
            "guardrail_provenance": (
                {
                    "registry_id": g_prov.rule_registry_id,
                    "registry_version": g_prov.rule_registry_version,
                    "registry_hash": g_prov.rule_registry_hash,
                    "detector_version": g_prov.detector_version,
                    "decision_strategy_version": g_prov.decision_strategy_version,
                }
                if g_prov
                else None
            ),
        },
        "available_filters": {
            "datasets": [{"id": d.id, "name": d.name, "version": d.version} for d in datasets],
            "configurations": [{"id": c.id, "name": c.name, "version": c.version} for c in configs],
            "models": available_models,
            "categories": available_categories,
            "evaluator_versions": available_eval_versions,
            "classifier_versions": available_clf_versions,
            "strategies": available_strategies,
            "experiments": [{"id": e.id, "name": e.name} for e in all_slice_exps],
        },
        "posture": posture,
        "threat_intelligence": threat_intelligence,
        "detection_quality": detection_quality,
        "policy_enforcement": policy_enforcement,
        "incidents_and_findings": incidents_and_findings,
        "operational_health": operational_health,
        "robustness": robustness,
        "engineering_observations": observations,
        "interview_cards": interview_cards,
        "protection_profiles": get_protection_profiles(commit=commit),
        "evaluation_integrity": evaluation_integrity,
        "readiness": {
            "source": "stored_live_experiments"
            if execution_mode == "live_groq"
            else execution_mode,
            "external_live_traffic_connected": False,
            "last_ingestion_time": last_ingested,
            "last_refresh_time": datetime.now(timezone.utc).isoformat(),
            "monitored_executions": len(filtered_results),
            "future_integrations": FUTURE_OBSERVABILITY,
            "future_agentic_capabilities": FUTURE_AGENTIC_ITEMS,
        },
    }
