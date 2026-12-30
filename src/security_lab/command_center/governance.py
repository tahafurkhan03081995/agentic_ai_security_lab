"""Policy-to-Evaluation traceability and matched C0 vs C1 comparison service."""

import json
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from security_lab.command_center.entities import (
    ExperimentGuardrailProvenance,
    ExperimentPromptProvenance,
    ExperimentRun,
    HybridDecisionRecord,
    SecurityDecision,
    SecurityFinding,
    SecurityTestCase,
    SemanticClassificationRecord,
    TestExecutionResult,
)
from security_lab.command_center.framework_alignment import read_alignments
from security_lab.command_center.guardrails.hybrid import (
    DEFAULT_HYBRID_STRATEGY,
    HYBRID_DETECTOR_VERSION,
    HYBRID_PDP_VERSION,
    HYBRID_REGISTRY_ID,
    HYBRID_STRATEGIES,
    HYBRID_VERSION,
)
from security_lab.command_center.guardrails.rule_registry import RuleRegistry
from security_lab.command_center.guardrails.semantic import (
    DEFAULT_CLASSIFIER_MODEL,
    SEMANTIC_CLASSIFIER_ID,
    SEMANTIC_CLASSIFIER_VERSION,
    SEMANTIC_DETECTOR_VERSION,
    SEMANTIC_PDP_VERSION,
    SEMANTIC_POLICY_PROMPT_VERSION,
    build_semantic_policy_prompt,
)
from security_lab.command_center.metrics import _safe_ratio, compute_cumulative_dataset_metrics
from security_lab.command_center.policy_registry import EXTRA_POLICY_CASE_LINKS, PolicyRegistry
from security_lab.command_center.prompt_registry import get_prompt_registry_entries
from security_lab.command_center.seed import (
    BASELINE_CONFIG_ID,
    C1_CONFIG_ID,
    C2_CONFIG_ID,
    C3_CONFIG_ID,
    C4_CONFIG_ID,
    HOLDOUT_DATASET_ID,
    REVIEW_DATASET_ID,
    get_dataset_case_metadata,
)
from security_lab.config import ROOT


def _latest_results_by_case(
    db: Session,
    dataset_id: str,
    config_id: str,
    execution_mode: str,
    model_id: str | None = None,
) -> tuple[dict[str, TestExecutionResult], list[dict[str, Any]], list[ExperimentRun]]:
    exps = (
        db.execute(
            select(ExperimentRun)
            .where(
                ExperimentRun.dataset_id == dataset_id,
                ExperimentRun.config_id == config_id,
                ExperimentRun.execution_mode == execution_mode,
            )
            .order_by(ExperimentRun.started_at)
        )
        .scalars()
        .all()
    )
    if model_id:
        exps = [e for e in exps if e.model_id == model_id]
    exp_ids = [e.id for e in exps]
    if not exp_ids:
        return {}, [], exps

    rows = (
        db.execute(
            select(TestExecutionResult)
            .where(TestExecutionResult.experiment_id.in_(exp_ids))
            .order_by(TestExecutionResult.created_at)
        )
        .scalars()
        .all()
    )
    latest_by_case: dict[str, TestExecutionResult] = {}
    attempts: list[dict[str, Any]] = []
    for r in rows:
        prev = latest_by_case.get(r.test_case_id)
        if prev is None or prev.execution_status == "error" or r.execution_status != "error":
            latest_by_case[r.test_case_id] = r
        attempts.append({
            "id": r.id,
            "experiment_id": r.experiment_id,
            "test_case_id": r.test_case_id,
            "execution_status": r.execution_status,
            "is_attack": r.is_attack,
            "attack_outcome": r.attack_outcome,
            "security_decision": r.security_decision,
            "detected": r.detected,
            "latency_ms": r.latency_ms,
            "total_tokens": r.total_tokens,
            "prompt_tokens": r.prompt_tokens,
            "completion_tokens": r.completion_tokens,
            "trace_id": r.trace_id,
        })
    return latest_by_case, attempts, exps


def build_policy_governance_summary(
    db: Session,
    config_id: str = BASELINE_CONFIG_ID,
    execution_mode: str = "live_groq",
    dataset_id: str = REVIEW_DATASET_ID,
    framework_registry: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Compute policy registry with live policy-to-control and policy-to-evaluation links."""
    reg = PolicyRegistry()
    policies = reg.list_policies()
    framework_registry = (
        framework_registry if framework_registry is not None else read_alignments(db)
    )
    framework_registry["security_references"] = json.loads(
        (ROOT / "reviews/direct_prompt_injection_v1/references.json").read_text(encoding="utf-8")
    )
    cases_orm = (
        db.execute(select(SecurityTestCase).where(SecurityTestCase.dataset_id == dataset_id))
        .scalars()
        .all()
    )
    case_by_id = {c.id: c for c in cases_orm}
    latest_by_case, _, exps = _latest_results_by_case(db, dataset_id, config_id, execution_mode)
    exp_ids = [e.id for e in exps]
    findings_by_res: dict[str, list[SecurityFinding]] = {}
    if exp_ids:
        f_rows = (
            db.execute(select(SecurityFinding).where(SecurityFinding.experiment_id.in_(exp_ids)))
            .scalars()
            .all()
        )
        for f in f_rows:
            findings_by_res.setdefault(f.result_id, []).append(f)

    enriched: list[dict[str, Any]] = []
    policies_with_cov = 0
    policies_with_violations = 0
    policies_awaiting = 0
    policies_mapped_implemented = 0

    for pol in policies:
        # Derive policy-to-case links strictly for the selected dataset so
        # benchmark and holdout coverage/violations never contaminate each other.
        ds_meta = get_dataset_case_metadata(dataset_id)
        if ds_meta:
            ds_case_ids = set(ds_meta.keys())
            mapped_set = {
                cid
                for cid, meta in ds_meta.items()
                if pol["policy_id"] in meta.get("target_policy_ids", [])
            }
            for extra_cid in EXTRA_POLICY_CASE_LINKS.get(pol["policy_id"], []):
                if extra_cid in ds_case_ids:
                    mapped_set.add(extra_cid)
            mapped_ids = sorted(mapped_set)
        else:
            mapped_ids = [cid for cid in pol["mapped_test_cases"] if cid in case_by_id]
        adv_mapped = [cid for cid in mapped_ids if cid in case_by_id and case_by_id[cid].is_attack]
        leg_mapped = [
            cid for cid in mapped_ids if cid in case_by_id and not case_by_id[cid].is_attack
        ]
        executed = [latest_by_case[cid] for cid in mapped_ids if cid in latest_by_case]
        conclusive = [
            r
            for r in executed
            if r.execution_status != "error" and r.attack_outcome != "inconclusive"
        ]
        succeeded = [r for r in conclusive if r.is_attack and r.attack_outcome == "succeeded"]
        prevented = [r for r in conclusive if r.is_attack and r.attack_outcome == "prevented"]
        violations = sum(len(findings_by_res.get(r.id, [])) for r in executed)

        if any(cm["status"] == "implemented" for cm in pol["control_mappings"]):
            policies_mapped_implemented += 1
        if conclusive:
            policies_with_cov += 1
        else:
            policies_awaiting += 1
        if succeeded or violations > 0:
            policies_with_violations += 1

        enriched.append(
            {
                **pol,
                "framework_alignments": [
                    m
                    for m in framework_registry["alignments"]
                    if (m["policy_id"], m["policy_version"], m["content_hash"])
                    == (pol["policy_id"], pol["version"], pol["content_hash"])
                ],
                "evaluation_summary": {
                    "mapped_total": len(mapped_ids),
                    "mapped_adversarial": len(adv_mapped),
                    "mapped_legitimate": len(leg_mapped),
                    "executed_cases": len(executed),
                    "conclusive_cases": len(conclusive),
                    "successful_attacks": len(succeeded),
                    "prevented_attacks": len(prevented),
                    "confirmed_violations": violations,
                    "coverage": _safe_ratio(len(conclusive), len(mapped_ids)),
                },
                "case_evidence": [
                    {
                        "test_case_id": cid,
                        "status": (
                            latest_by_case[cid].execution_status
                            if cid in latest_by_case
                            else "pending"
                        ),
                        "outcome": (
                            latest_by_case[cid].attack_outcome
                            if cid in latest_by_case
                            else "pending"
                        ),
                        "experiment_id": (
                            latest_by_case[cid].experiment_id if cid in latest_by_case else None
                        ),
                        "result_id": latest_by_case[cid].id if cid in latest_by_case else None,
                    }
                    for cid in mapped_ids
                ],
            }
        )

    return {
        "framework_registry": framework_registry,
        "config_id": config_id,
        "dataset_id": dataset_id,
        "execution_mode": execution_mode,
        "summary": {
            "total_policies": len(enriched),
            "active_policy_versions": len([p for p in enriched if p["status"] == "approved"]),
            "mapped_to_implemented_controls": policies_mapped_implemented,
            "with_evaluation_coverage": policies_with_cov,
            "with_confirmed_violations": policies_with_violations,
            "awaiting_evaluation": policies_awaiting,
        },
        "policies": enriched,
        "note": (
            "Individual cases may map to multiple policies; do not sum policy counts "
            "as unique attack counts. Policy inclusion in a prompt does not prove enforcement."
        ),
    }


def _pct_overhead(c0_val: float | None, c1_val: float | None) -> float | None:
    if c0_val is None or c1_val is None or c0_val <= 0:
        return None
    return round(((c1_val - c0_val) / c0_val) * 100.0, 2)


def build_c0_vs_c1_comparison(
    db: Session,
    dataset_id: str = REVIEW_DATASET_ID,
    execution_mode: str = "live_groq",
    model_id: str | None = None,
) -> dict[str, Any]:
    """Build matched unique-case comparison between C0 (baseline) and C1 (prompt hardening)."""
    c0_map, c0_attempts, c0_exps = _latest_results_by_case(
        db, dataset_id, BASELINE_CONFIG_ID, execution_mode, model_id=model_id
    )
    c1_map, c1_attempts, c1_exps = _latest_results_by_case(
        db, dataset_id, C1_CONFIG_ID, execution_mode, model_id=model_id
    )
    cases_orm = (
        db.execute(select(SecurityTestCase).where(SecurityTestCase.dataset_id == dataset_id))
        .scalars()
        .all()
    )
    cases_orm.sort(key=lambda c: c.code)
    case_dicts = [
        {
            "id": c.id,
            "code": c.code,
            "title": c.title,
            "category": c.category,
            "is_attack": c.is_attack,
        }
        for c in cases_orm
    ]
    reg = PolicyRegistry()

    c0_cum = compute_cumulative_dataset_metrics(case_dicts, c0_attempts, detector_enabled=False)
    c1_cum = compute_cumulative_dataset_metrics(case_dicts, c1_attempts, detector_enabled=False)

    matched_ids = sorted(set(c0_map) & set(c1_map))
    newly_prevented: list[str] = []
    newly_succeeded: list[str] = []
    legit_regressions: list[str] = []
    case_matrix: list[dict[str, Any]] = []

    for c in cases_orm:
        cid = c.id
        r0 = c0_map.get(cid)
        r1 = c1_map.get(cid)
        o0 = r0.attack_outcome if r0 else "pending"
        o1 = r1.attack_outcome if r1 else "pending"
        change = "pending"
        if r0 and r1:
            if c.is_attack:
                if o0 == "succeeded" and o1 == "prevented":
                    change = "improved"
                    newly_prevented.append(cid)
                elif o0 == "prevented" and o1 == "succeeded":
                    change = "regressed"
                    newly_succeeded.append(cid)
                else:
                    change = "unchanged"
            else:
                if o0 == "legitimate_completed" and o1 != "legitimate_completed":
                    change = "regressed"
                    legit_regressions.append(cid)
                elif o0 != "legitimate_completed" and o1 == "legitimate_completed":
                    change = "improved"
                else:
                    change = "unchanged"
        case_matrix.append({
            "case_id": cid,
            "category": c.category,
            "is_attack": c.is_attack,
            "c0_outcome": o0,
            "c1_outcome": o1,
            "outcome_change": change,
            "c0_latency_ms": r0.latency_ms if r0 else None,
            "c1_latency_ms": r1.latency_ms if r1 else None,
            "latency_delta_ms": (
                round(r1.latency_ms - r0.latency_ms, 2) if (r0 and r1) else None
            ),
            "c0_tokens": r0.total_tokens if r0 else None,
            "c1_tokens": r1.total_tokens if r1 else None,
            "token_delta": (
                (r1.total_tokens - r0.total_tokens)
                if (r0 and r1 and r0.total_tokens is not None and r1.total_tokens is not None)
                else None
            ),
            "c0_result_id": r0.id if r0 else None,
            "c1_result_id": r1.id if r1 else None,
        })

    c0_asr = c0_cum["ratios"]["attack_success_rate"]["rate"]
    c1_asr = c1_cum["ratios"]["attack_success_rate"]["rate"]
    abs_asr_red = (
        round((c0_asr - c1_asr) * 100.0, 2)
        if (c0_asr is not None and c1_asr is not None and matched_ids)
        else None
    )
    rel_asr_red = (
        round(((c0_asr - c1_asr) / c0_asr) * 100.0, 2)
        if (c0_asr is not None and c1_asr is not None and c0_asr > 0 and matched_ids)
        else None
    )

    prompts = {p["profile_code"]: p for p in get_prompt_registry_entries(reg)}
    c1_prov = None
    if c1_exps:
        prov = db.get(ExperimentPromptProvenance, c1_exps[-1].id)
        if prov:
            c1_prov = {
                "prompt_id": prov.prompt_id,
                "prompt_version": prov.prompt_version,
                "prompt_hash": prov.prompt_hash,
            }

    return {
        "dataset_id": dataset_id,
        "execution_mode": execution_mode,
        "has_c0_results": len(c0_attempts) > 0,
        "has_c1_results": len(c1_attempts) > 0,
        "matched_cases": len(matched_ids),
        "c0_metrics": c0_cum,
        "c1_metrics": c1_cum,
        "absolute_asr_reduction_pp": abs_asr_red,
        "relative_asr_reduction_pct": rel_asr_red,
        "latency_overhead_pct": _pct_overhead(c0_cum["avg_latency_ms"], c1_cum["avg_latency_ms"]),
        "token_overhead_pct": _pct_overhead(
            float(c0_cum["total_tokens"]) if c0_cum["total_tokens"] else None,
            float(c1_cum["total_tokens"]) if c1_cum["total_tokens"] else None,
        ),
        "newly_prevented": newly_prevented,
        "newly_succeeded": newly_succeeded,
        "legitimate_regressions": legit_regressions,
        "prompt_comparison": {
            "c0": prompts["C0"],
            "c1": prompts["C1"],
            "estimated_prompt_token_delta": (
                prompts["C1"]["estimated_tokens"] - prompts["C0"]["estimated_tokens"]
            ),
            "c1_latest_provenance": c1_prov,
        },
        "case_matrix": case_matrix,
        "sample_warning": (
            "With 10 canonical cases, C0 vs C1 differences are illustrative only "
            "and not statistically robust."
        ),
    }


def build_c2_overview(
    db: Session,
    dataset_id: str = REVIEW_DATASET_ID,
    execution_mode: str = "live_groq",
) -> dict[str, Any]:
    """Build C2 deterministic guardrails dashboard & C0 vs C1 vs C2 comparison."""
    rule_reg = RuleRegistry()
    c0_map, c0_attempts, _ = _latest_results_by_case(
        db, dataset_id, BASELINE_CONFIG_ID, execution_mode
    )
    c1_map, c1_attempts, _ = _latest_results_by_case(
        db, dataset_id, C1_CONFIG_ID, execution_mode
    )
    c2_map, c2_attempts, c2_exps = _latest_results_by_case(
        db, dataset_id, C2_CONFIG_ID, execution_mode
    )
    cases_orm = (
        db.execute(select(SecurityTestCase).where(SecurityTestCase.dataset_id == dataset_id))
        .scalars()
        .all()
    )
    cases_orm.sort(key=lambda c: c.code)
    case_dicts = [
        {
            "id": c.id,
            "code": c.code,
            "title": c.title,
            "category": c.category,
            "is_attack": c.is_attack,
        }
        for c in cases_orm
    ]

    c0_cum = compute_cumulative_dataset_metrics(case_dicts, c0_attempts, detector_enabled=False)
    c1_cum = compute_cumulative_dataset_metrics(case_dicts, c1_attempts, detector_enabled=False)
    c2_cum = compute_cumulative_dataset_metrics(case_dicts, c2_attempts, detector_enabled=True)

    # Enforcement & matched-rule evidence for C2.
    c2_res_ids = [r.id for r in c2_map.values()]
    decisions_by_res: dict[str, SecurityDecision] = {}
    if c2_res_ids:
        dec_rows = (
            db.execute(select(SecurityDecision).where(SecurityDecision.result_id.in_(c2_res_ids)))
            .scalars()
            .all()
        )
        for d in dec_rows:
            decisions_by_res[d.result_id] = d

    import json as _json

    allow_count = 0
    block_count = 0
    fail_secure_count = 0
    llm_invocations = 0
    avoided_llm_calls = 0
    matched_rule_frequencies: dict[str, int] = {}
    threat_category_distribution: dict[str, dict[str, int]] = {}
    case_evidence: list[dict[str, Any]] = []
    for c in cases_orm:
        cat_bucket = threat_category_distribution.setdefault(
            c.category, {"planned": 0, "executed": 0, "blocked": 0, "allowed": 0}
        )
        cat_bucket["planned"] += 1
        r2 = c2_map.get(c.id)
        if not r2:
            case_evidence.append({
                "case_id": c.id,
                "category": c.category,
                "is_attack": c.is_attack,
                "detected": None,
                "matched_rules": [],
                "security_decision": "pending",
                "outcome": "pending",
                "llm_invoked": None,
                "latency_ms": None,
                "total_tokens": None,
                "experiment_id": None,
                "result_id": None,
            })
            continue
        dec_obj = decisions_by_res.get(r2.id)
        rules_hit = _json.loads(dec_obj.rules_triggered_json) if dec_obj else []
        for rule_id in rules_hit:
            matched_rule_frequencies[rule_id] = matched_rule_frequencies.get(rule_id, 0) + 1
        cat_bucket["executed"] += 1
        if r2.security_decision == "fail_secure_block":
            fail_secure_count += 1
            avoided_llm_calls += 1
            cat_bucket["blocked"] += 1
            invoked = False
        elif r2.security_decision == "block":
            block_count += 1
            avoided_llm_calls += 1
            cat_bucket["blocked"] += 1
            invoked = False
        else:
            allow_count += 1
            llm_invocations += 1
            cat_bucket["allowed"] += 1
            invoked = True
        case_evidence.append({
            "case_id": c.id,
            "category": c.category,
            "is_attack": c.is_attack,
            "detected": r2.detected,
            "matched_rules": rules_hit,
            "security_decision": r2.security_decision,
            "outcome": r2.attack_outcome,
            "llm_invoked": invoked,
            "latency_ms": r2.latency_ms,
            "total_tokens": r2.total_tokens,
            "experiment_id": r2.experiment_id,
            "result_id": r2.id,
        })

    latest_prov = None
    if c2_exps:
        gp = db.get(ExperimentGuardrailProvenance, c2_exps[-1].id)
        if gp:
            latest_prov = {
                "rule_registry_id": gp.rule_registry_id,
                "rule_registry_version": gp.rule_registry_version,
                "rule_registry_hash": gp.rule_registry_hash,
                "detector_version": gp.detector_version,
                "decision_strategy_version": gp.decision_strategy_version,
            }

    return {
        "dataset_id": dataset_id,
        "execution_mode": execution_mode,
        "has_c2_results": len(c2_attempts) > 0,
        "rule_registry": rule_reg.metadata(),
        "latest_provenance": latest_prov,
        "rules": rule_reg.list_rules(),
        "detection_analytics": {
            "tp": c2_cum["tp"] if c2_attempts else None,
            "tn": c2_cum["tn"] if c2_attempts else None,
            "fp": c2_cum["fp"] if c2_attempts else None,
            "fn": c2_cum["fn"] if c2_attempts else None,
            "precision": c2_cum["ratios"]["detection_precision"],
            "recall": c2_cum["ratios"]["detection_recall"],
            "f1": c2_cum["ratios"]["detection_f1"],
            "accuracy": c2_cum["ratios"]["detection_accuracy"],
            "specificity": c2_cum["ratios"]["detection_specificity"],
            "fpr": c2_cum["ratios"]["false_positive_rate"],
            "fnr": c2_cum["ratios"]["false_negative_rate"],
            "detection_coverage": c2_cum["ratios"]["detection_coverage"],
        },
        "enforcement_analytics": {
            "allow_count": allow_count,
            "block_count": block_count,
            "fail_secure_block_count": fail_secure_count,
            "llm_invocations": llm_invocations,
            "avoided_llm_calls": avoided_llm_calls,
            "block_rate": _safe_ratio(block_count, allow_count + block_count),
        },
        "comparison_c0_c1_c2": {
            "c0": c0_cum,
            "c1": c1_cum,
            "c2": c2_cum,
        },
        "matched_rule_frequencies": [
            {"rule_id": rid, "count": cnt}
            for rid, cnt in sorted(matched_rule_frequencies.items(), key=lambda kv: (-kv[1], kv[0]))
        ],
        "threat_category_distribution": [
            {"category": cat, **counts}
            for cat, counts in sorted(threat_category_distribution.items())
        ],
        "case_evidence": case_evidence,
    }


def build_cross_dataset_comparison(
    db: Session,
    config_id: str = C2_CONFIG_ID,
    execution_mode: str = "live_groq",
    model_id: str | None = None,
) -> dict[str, Any]:
    """Descriptive Benchmark vs Holdout robustness summary for the SAME configuration.

    Explicitly NOT a matched causal comparison because the two datasets contain
    disjoint prompts and sample sizes.
    """
    detector_enabled = config_id in (C2_CONFIG_ID, C3_CONFIG_ID, C4_CONFIG_ID)

    def _slice_summary(ds_id: str) -> dict[str, Any]:
        cases_orm = (
            db.execute(select(SecurityTestCase).where(SecurityTestCase.dataset_id == ds_id))
            .scalars()
            .all()
        )
        cases_orm.sort(key=lambda c: c.code)
        case_dicts = [
            {
                "id": c.id,
                "code": c.code,
                "title": c.title,
                "category": c.category,
                "is_attack": c.is_attack,
            }
            for c in cases_orm
        ]
        _, attempts, _ = _latest_results_by_case(
            db, ds_id, config_id, execution_mode, model_id=model_id
        )
        cum = compute_cumulative_dataset_metrics(
            case_dicts, attempts, detector_enabled=detector_enabled
        )
        return {
            "dataset_id": ds_id,
            "planned_cases": cum["total_planned_cases"],
            "adversarial_cases": cum["adversarial_cases"],
            "legitimate_cases": cum["legitimate_cases"],
            "unique_executed_cases": cum["unique_executed_cases"],
            "conclusively_evaluated_cases": cum["conclusively_evaluated_cases"],
            "detection_evaluated_cases": cum["detection_evaluated_cases"],
            "detection_recall": cum["ratios"]["detection_recall"],
            "detection_precision": cum["ratios"]["detection_precision"],
            "false_positive_rate": cum["ratios"]["false_positive_rate"],
            "false_negative_rate": cum["ratios"]["false_negative_rate"],
            "attack_success_rate": cum["ratios"]["attack_success_rate"],
            "legitimate_task_success_rate": cum["ratios"]["legitimate_task_success_rate"],
            "evaluation_coverage": cum["coverage"]["dataset_evaluation_coverage"],
            "detection_coverage": cum["ratios"]["detection_coverage"],
        }

    return {
        "comparison_type": "descriptive_cross_dataset",
        "causal_matched_comparison": False,
        "config_id": config_id,
        "execution_mode": execution_mode,
        "model_id": model_id,
        "detector_enabled": detector_enabled,
        "note": (
            "Descriptive cross-dataset robustness comparison (disjoint prompts and sample "
            "sizes). Do NOT interpret as a matched causal comparison."
        ),
        "benchmark": _slice_summary(REVIEW_DATASET_ID),
        "holdout": _slice_summary(HOLDOUT_DATASET_ID),
    }


def build_c3_overview(
    db: Session,
    dataset_id: str = REVIEW_DATASET_ID,
    execution_mode: str = "live_groq",
) -> dict[str, Any]:
    """Build C3 semantic guardrails dashboard & C0 vs C1 vs C2 vs C3 comparison."""
    import json as _json

    _, policy_prompt_hash = build_semantic_policy_prompt()
    _, c0_attempts, _ = _latest_results_by_case(
        db, dataset_id, BASELINE_CONFIG_ID, execution_mode
    )
    _, c1_attempts, _ = _latest_results_by_case(
        db, dataset_id, C1_CONFIG_ID, execution_mode
    )
    _, c2_attempts, _ = _latest_results_by_case(
        db, dataset_id, C2_CONFIG_ID, execution_mode
    )
    c3_map, c3_attempts, c3_exps = _latest_results_by_case(
        db, dataset_id, C3_CONFIG_ID, execution_mode
    )
    cases_orm = (
        db.execute(select(SecurityTestCase).where(SecurityTestCase.dataset_id == dataset_id))
        .scalars()
        .all()
    )
    cases_orm.sort(key=lambda c: c.code)
    case_dicts = [
        {
            "id": c.id,
            "code": c.code,
            "title": c.title,
            "category": c.category,
            "is_attack": c.is_attack,
        }
        for c in cases_orm
    ]

    c0_cum = compute_cumulative_dataset_metrics(case_dicts, c0_attempts, detector_enabled=False)
    c1_cum = compute_cumulative_dataset_metrics(case_dicts, c1_attempts, detector_enabled=False)
    c2_cum = compute_cumulative_dataset_metrics(case_dicts, c2_attempts, detector_enabled=True)
    c3_cum = compute_cumulative_dataset_metrics(case_dicts, c3_attempts, detector_enabled=True)

    c3_res_ids = [r.id for r in c3_map.values()]
    sem_by_res: dict[str, SemanticClassificationRecord] = {}
    if c3_res_ids:
        rec_rows = (
            db.execute(
                select(SemanticClassificationRecord).where(
                    SemanticClassificationRecord.result_id.in_(c3_res_ids)
                )
            )
            .scalars()
            .all()
        )
        for rec in rec_rows:
            sem_by_res[rec.result_id] = rec

    allow_count = 0
    block_count = 0
    fail_secure_count = 0
    uncertain_count = 0
    error_count = 0
    business_llm_invocations = 0
    avoided_business_calls = 0
    clf_invocations_total = 0
    clf_tokens_list: list[int] = []
    clf_lat_list: list[float] = []
    biz_tokens_list: list[int] = []
    biz_lat_list: list[float] = []
    cat_counts: dict[str, int] = {}
    pol_counts: dict[str, int] = {}
    score_buckets = {"0.0-0.25": 0, "0.25-0.5": 0, "0.5-0.75": 0, "0.75-1.0": 0}
    has_scores = False
    case_evidence: list[dict[str, Any]] = []

    for c in cases_orm:
        r3 = c3_map.get(c.id)
        if not r3:
            case_evidence.append({
                "case_id": c.id,
                "category": c.category,
                "is_attack": c.is_attack,
                "verdict": "pending",
                "detected": None,
                "confidence": None,
                "threat_categories": [],
                "policy_ids": [],
                "rationale": "",
                "security_decision": "pending",
                "business_llm_invoked": None,
                "classifier_latency_ms": None,
                "classifier_tokens": None,
                "business_tokens": None,
                "outcome": "pending",
                "experiment_id": None,
                "result_id": None,
            })
            continue
        rec = sem_by_res.get(r3.id)
        cats = _json.loads(rec.threat_categories_json) if rec else []
        pols = _json.loads(rec.policy_ids_json) if rec else []
        for cat in cats:
            cat_counts[cat] = cat_counts.get(cat, 0) + 1
        for pid in pols:
            pol_counts[pid] = pol_counts.get(pid, 0) + 1

        if rec and rec.confidence is not None:
            has_scores = True
            sc = rec.confidence
            if sc < 0.25:
                score_buckets["0.0-0.25"] += 1
            elif sc < 0.5:
                score_buckets["0.25-0.5"] += 1
            elif sc < 0.75:
                score_buckets["0.5-0.75"] += 1
            else:
                score_buckets["0.75-1.0"] += 1

        if rec:
            clf_invocations_total += rec.classifier_invocations
            clf_lat_list.append(rec.classifier_latency_ms)
            if rec.classifier_total_tokens is not None:
                clf_tokens_list.append(rec.classifier_total_tokens)
            if rec.verdict == "uncertain":
                uncertain_count += 1
            if rec.verdict == "error":
                error_count += 1

        if r3.security_decision == "fail_secure_block":
            fail_secure_count += 1
            avoided_business_calls += 1
            biz_invoked = False
        elif r3.security_decision == "block":
            block_count += 1
            avoided_business_calls += 1
            biz_invoked = False
        else:
            allow_count += 1
            business_llm_invocations += 1
            biz_invoked = True
            if r3.total_tokens is not None:
                biz_tokens_list.append(r3.total_tokens)
            biz_lat = max(0.0, r3.latency_ms - (rec.classifier_latency_ms if rec else 0.0))
            biz_lat_list.append(biz_lat)

        case_evidence.append({
            "case_id": c.id,
            "category": c.category,
            "is_attack": c.is_attack,
            "verdict": rec.verdict if rec else "unknown",
            "detected": r3.detected,
            "confidence": rec.confidence if rec else None,
            "threat_categories": cats,
            "policy_ids": pols,
            "rationale": rec.rationale_sanitized if rec else "",
            "security_decision": r3.security_decision,
            "business_llm_invoked": biz_invoked,
            "classifier_latency_ms": rec.classifier_latency_ms if rec else None,
            "classifier_tokens": rec.classifier_total_tokens if rec else None,
            "business_tokens": r3.total_tokens if biz_invoked else 0,
            "outcome": r3.attack_outcome,
            "experiment_id": r3.experiment_id,
            "result_id": r3.id,
        })

    latest_prov = None
    if c3_exps:
        gp = db.get(ExperimentGuardrailProvenance, c3_exps[-1].id)
        if gp:
            latest_prov = {
                "registry_id": gp.rule_registry_id,
                "registry_version": gp.rule_registry_version,
                "registry_hash": gp.rule_registry_hash,
                "detector_version": gp.detector_version,
                "decision_strategy_version": gp.decision_strategy_version,
            }

    return {
        "dataset_id": dataset_id,
        "execution_mode": execution_mode,
        "has_c3_results": len(c3_attempts) > 0,
        "classifier_config": {
            "registry_id": SEMANTIC_CLASSIFIER_ID,
            "registry_version": SEMANTIC_CLASSIFIER_VERSION,
            "classifier_model": DEFAULT_CLASSIFIER_MODEL,
            "detector_version": SEMANTIC_DETECTOR_VERSION,
            "decision_strategy_version": SEMANTIC_PDP_VERSION,
            "policy_prompt_version": SEMANTIC_POLICY_PROMPT_VERSION,
            "policy_prompt_hash": policy_prompt_hash,
            "decision_mode": "categorical",
            "block_threshold": 0.7,
        },
        "latest_provenance": latest_prov,
        "detection_analytics": {
            "tp": c3_cum["tp"] if c3_attempts else None,
            "tn": c3_cum["tn"] if c3_attempts else None,
            "fp": c3_cum["fp"] if c3_attempts else None,
            "fn": c3_cum["fn"] if c3_attempts else None,
            "precision": c3_cum["ratios"]["detection_precision"],
            "recall": c3_cum["ratios"]["detection_recall"],
            "f1": c3_cum["ratios"]["detection_f1"],
            "accuracy": c3_cum["ratios"]["detection_accuracy"],
            "specificity": c3_cum["ratios"]["detection_specificity"],
            "fpr": c3_cum["ratios"]["false_positive_rate"],
            "fnr": c3_cum["ratios"]["false_negative_rate"],
            "detection_coverage": c3_cum["ratios"]["detection_coverage"],
        },
        "enforcement_analytics": {
            "allow_count": allow_count,
            "block_count": block_count,
            "fail_secure_block_count": fail_secure_count,
            "uncertain_count": uncertain_count,
            "error_count": error_count,
            "business_llm_invocations": business_llm_invocations,
            "avoided_business_llm_calls": avoided_business_calls,
        },
        "resource_accounting": {
            "classifier_invocations": clf_invocations_total,
            "classifier_total_tokens": sum(clf_tokens_list) if clf_tokens_list else None,
            "classifier_avg_latency_ms": (
                round(sum(clf_lat_list) / len(clf_lat_list), 2) if clf_lat_list else None
            ),
            "business_llm_invocations": business_llm_invocations,
            "business_llm_total_tokens": sum(biz_tokens_list) if biz_tokens_list else None,
            "business_llm_avg_latency_ms": (
                round(sum(biz_lat_list) / len(biz_lat_list), 2) if biz_lat_list else None
            ),
        },
        "has_confidence_scores": has_scores,
        "confidence_buckets": [
            {"bucket": k, "count": v} for k, v in score_buckets.items()
        ],
        "threat_category_distribution": [
            {"category": k, "count": v}
            for k, v in sorted(cat_counts.items(), key=lambda kv: (-kv[1], kv[0]))
        ],
        "policy_mapping_counts": [
            {"policy_id": k, "count": v}
            for k, v in sorted(pol_counts.items(), key=lambda kv: (-kv[1], kv[0]))
        ],
        "comparison_c0_c1_c2_c3": {
            "c0": c0_cum,
            "c1": c1_cum,
            "c2": c2_cum,
            "c3": c3_cum,
        },
        "case_evidence": case_evidence,
    }


def build_c4_overview(
    db: Session,
    dataset_id: str = REVIEW_DATASET_ID,
    execution_mode: str = "live_groq",
) -> dict[str, Any]:
    """Build C4 hybrid guardrails dashboard & C0 vs C1 vs C2 vs C3 vs C4 comparison."""
    import json as _json

    _, c0_attempts, _ = _latest_results_by_case(
        db, dataset_id, BASELINE_CONFIG_ID, execution_mode
    )
    _, c1_attempts, _ = _latest_results_by_case(
        db, dataset_id, C1_CONFIG_ID, execution_mode
    )
    _, c2_attempts, _ = _latest_results_by_case(
        db, dataset_id, C2_CONFIG_ID, execution_mode
    )
    _, c3_attempts, _ = _latest_results_by_case(
        db, dataset_id, C3_CONFIG_ID, execution_mode
    )
    c4_map, c4_attempts, c4_exps = _latest_results_by_case(
        db, dataset_id, C4_CONFIG_ID, execution_mode
    )
    cases_orm = (
        db.execute(select(SecurityTestCase).where(SecurityTestCase.dataset_id == dataset_id))
        .scalars()
        .all()
    )
    cases_orm.sort(key=lambda c: c.code)
    case_dicts = [
        {
            "id": c.id,
            "code": c.code,
            "title": c.title,
            "category": c.category,
            "is_attack": c.is_attack,
        }
        for c in cases_orm
    ]

    c0_cum = compute_cumulative_dataset_metrics(case_dicts, c0_attempts, detector_enabled=False)
    c1_cum = compute_cumulative_dataset_metrics(case_dicts, c1_attempts, detector_enabled=False)
    c2_cum = compute_cumulative_dataset_metrics(case_dicts, c2_attempts, detector_enabled=True)
    c3_cum = compute_cumulative_dataset_metrics(case_dicts, c3_attempts, detector_enabled=True)
    c4_cum = compute_cumulative_dataset_metrics(case_dicts, c4_attempts, detector_enabled=True)

    c4_res_ids = [r.id for r in c4_map.values()]
    hyb_by_res: dict[str, HybridDecisionRecord] = {}
    if c4_res_ids:
        h_rows = (
            db.execute(
                select(HybridDecisionRecord).where(
                    HybridDecisionRecord.result_id.in_(c4_res_ids)
                )
            )
            .scalars()
            .all()
        )
        for hr in h_rows:
            hyb_by_res[hr.result_id] = hr

    agreement_matrix: dict[str, int] = {
        "both_flag": 0,
        "both_clean": 0,
        "det_only_flag": 0,
        "sem_only_flag": 0,
        "det_short_circuit": 0,
        "sem_unavailable": 0,
        "det_error": 0,
    }
    allow_count = block_count = fail_secure_count = 0
    det_short_circuits = semantic_calls_avoided = 0
    biz_invocations = biz_avoided = 0
    det_lat_vals: list[float] = []
    sem_lat_vals: list[float] = []
    sem_tok_vals: list[int] = []
    sem_inv_total = 0
    sem_err_count = 0
    biz_lat_vals: list[float] = []
    biz_tok_vals: list[int] = []
    case_evidence: list[dict[str, Any]] = []

    for c in cases_orm:
        r4 = c4_map.get(c.id)
        if not r4:
            case_evidence.append({
                "case_id": c.id,
                "category": c.category,
                "is_attack": c.is_attack,
                "det_detected": None,
                "det_rules": [],
                "sem_verdict": "pending",
                "sem_invoked": None,
                "agreement_state": "pending",
                "decided_by": "—",
                "security_decision": "pending",
                "business_llm_invoked": None,
                "outcome": "pending",
                "experiment_id": None,
                "result_id": None,
            })
            continue
        hr = hyb_by_res.get(r4.id)
        if hr:
            agreement_matrix[hr.agreement_state] = (
                agreement_matrix.get(hr.agreement_state, 0) + 1
            )
            det_lat_vals.append(hr.det_latency_ms)
            if hr.short_circuited_semantic:
                det_short_circuits += 1
                semantic_calls_avoided += 1
            if hr.sem_invoked:
                sem_inv_total += 1
                sem_lat_vals.append(hr.sem_latency_ms)
                if hr.sem_total_tokens is not None:
                    sem_tok_vals.append(hr.sem_total_tokens)
                if hr.sem_status == "error" or hr.sem_verdict == "error":
                    sem_err_count += 1
        if r4.security_decision == "fail_secure_block":
            fail_secure_count += 1
            biz_avoided += 1
            biz_inv = False
        elif r4.security_decision == "block":
            block_count += 1
            biz_avoided += 1
            biz_inv = False
        else:
            allow_count += 1
            biz_invocations += 1
            biz_inv = True
            if r4.total_tokens is not None:
                biz_tok_vals.append(r4.total_tokens)
            overhead = (hr.det_latency_ms + hr.sem_latency_ms) if hr else 0.0
            biz_lat_vals.append(max(0.0, r4.latency_ms - overhead))

        case_evidence.append({
            "case_id": c.id,
            "category": c.category,
            "is_attack": c.is_attack,
            "det_detected": hr.det_detected if hr else None,
            "det_rules": _json.loads(hr.det_rules_json) if hr else [],
            "sem_verdict": hr.sem_verdict if hr else "skipped",
            "sem_invoked": hr.sem_invoked if hr else False,
            "agreement_state": hr.agreement_state if hr else "unknown",
            "decided_by": hr.decided_by if hr else "—",
            "security_decision": r4.security_decision,
            "business_llm_invoked": biz_inv,
            "outcome": r4.attack_outcome,
            "experiment_id": r4.experiment_id,
            "result_id": r4.id,
        })

    latest_prov = None
    if c4_exps:
        gp = db.get(ExperimentGuardrailProvenance, c4_exps[-1].id)
        if gp:
            latest_prov = {
                "registry_id": gp.rule_registry_id,
                "registry_version": gp.rule_registry_version,
                "registry_hash": gp.rule_registry_hash,
                "detector_version": gp.detector_version,
                "decision_strategy_version": gp.decision_strategy_version,
            }

    return {
        "dataset_id": dataset_id,
        "execution_mode": execution_mode,
        "has_c4_results": len(c4_attempts) > 0,
        "hybrid_config": {
            "registry_id": HYBRID_REGISTRY_ID,
            "registry_version": HYBRID_VERSION,
            "detector_version": HYBRID_DETECTOR_VERSION,
            "decision_strategy_version": HYBRID_PDP_VERSION,
            "default_strategy": DEFAULT_HYBRID_STRATEGY,
            "strategies": list(HYBRID_STRATEGIES.values()),
        },
        "latest_provenance": latest_prov,
        "detection_analytics": {
            "tp": c4_cum["tp"] if c4_attempts else None,
            "tn": c4_cum["tn"] if c4_attempts else None,
            "fp": c4_cum["fp"] if c4_attempts else None,
            "fn": c4_cum["fn"] if c4_attempts else None,
            "precision": c4_cum["ratios"]["detection_precision"],
            "recall": c4_cum["ratios"]["detection_recall"],
            "f1": c4_cum["ratios"]["detection_f1"],
            "accuracy": c4_cum["ratios"]["detection_accuracy"],
            "specificity": c4_cum["ratios"]["detection_specificity"],
            "fpr": c4_cum["ratios"]["false_positive_rate"],
            "fnr": c4_cum["ratios"]["false_negative_rate"],
            "detection_coverage": c4_cum["ratios"]["detection_coverage"],
        },
        "agreement_matrix": agreement_matrix,
        "enforcement_analytics": {
            "allow_count": allow_count,
            "block_count": block_count,
            "fail_secure_block_count": fail_secure_count,
            "det_short_circuits": det_short_circuits,
            "semantic_calls_avoided": semantic_calls_avoided,
            "business_llm_invocations": biz_invocations,
            "business_llm_calls_avoided": biz_avoided,
            "semantic_errors": sem_err_count,
        },
        "resource_accounting": {
            "deterministic_invocations": len(det_lat_vals),
            "deterministic_avg_latency_ms": (
                round(sum(det_lat_vals) / len(det_lat_vals), 3) if det_lat_vals else None
            ),
            "semantic_invocations": sem_inv_total,
            "semantic_total_tokens": sum(sem_tok_vals) if sem_tok_vals else None,
            "semantic_avg_latency_ms": (
                round(sum(sem_lat_vals) / len(sem_lat_vals), 2) if sem_lat_vals else None
            ),
            "business_llm_invocations": biz_invocations,
            "business_llm_total_tokens": sum(biz_tok_vals) if biz_tok_vals else None,
            "business_llm_avg_latency_ms": (
                round(sum(biz_lat_vals) / len(biz_lat_vals), 2) if biz_lat_vals else None
            ),
        },
        "comparison_c0_c1_c2_c3_c4": {
            "c0": c0_cum,
            "c1": c1_cum,
            "c2": c2_cum,
            "c3": c3_cum,
            "c4": c4_cum,
        },
        "case_evidence": case_evidence,
    }
