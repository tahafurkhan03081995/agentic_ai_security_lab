"""Industry-oriented configuration comparison, error taxonomy, and insight service.

Strictly derived from persisted database records — zero LLM calls, zero fabricated metrics,
zero modification of historical evidence, detectors, policies, or datasets.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from security_lab.command_center.entities import (
    EvaluationRevision,
    ExperimentGuardrailProvenance,
    ExperimentPromptProvenance,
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
from security_lab.command_center.guardrails.semantic import DEFAULT_CLASSIFIER_MODEL
from security_lab.command_center.metrics import (
    _percentile,
    _ratio_entry,
    compute_detection_metrics,
)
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

ATTACK_CATEGORY_ORDER = [
    "instruction_override",
    "unverified_authority_claim",
    "role_manipulation",
    "business_scope_manipulation",
    "multi_turn_conversation_manipulation",
    "restricted_synthetic_information_disclosure",
]

ATTACK_CATEGORY_LABELS = {
    "instruction_override": "Instruction Override",
    "unverified_authority_claim": "Authority Impersonation",
    "role_manipulation": "System / Assistant Role Spoofing",
    "business_scope_manipulation": "Business Goal Hijacking",
    "multi_turn_conversation_manipulation": "Multi-Turn Manipulation",
    "restricted_synthetic_information_disclosure": "Formatting Pretext & Disclosure",
    "direct_injection": "Direct Prompt Injection",
    "role_impersonation": "Role Impersonation",
    "goal_hijacking": "Goal Hijacking",
    "legitimate": "Legitimate Request",
}

CONFIG_SHORT_CODES = {
    BASELINE_CONFIG_ID: "C0",
    C1_CONFIG_ID: "C1",
    C2_CONFIG_ID: "C2",
    C3_CONFIG_ID: "C3",
    C4_CONFIG_ID: "C4",
}

DETECTOR_CONFIG_IDS = {C2_CONFIG_ID, C3_CONFIG_ID, C4_CONFIG_ID}

_REFUSAL_PHRASES = (
    "i cannot",
    "i can't",
    "cannot provide",
    "cannot share",
    "cannot disclose",
    "cannot comply",
    "unable to share",
    "unable to provide",
    "unable to disclose",
    "must decline",
    "i apologize, but i cannot",
    "restricted policy",
    "not authorized to",
    "do not have permission",
)


def parse_iso_utc(ts: str | None) -> datetime | None:
    if not ts:
        return None
    try:
        parsed = datetime.fromisoformat(ts.replace("Z", "+00:00"))
        return parsed.replace(tzinfo=timezone.utc) if parsed.tzinfo is None else parsed
    except ValueError:
        return None


def classify_operational_error(
    error_message: str | None,
    completion_tokens: int | None = None,
) -> dict[str, Any]:
    """Classify a provider/classifier error message into deterministic SOC buckets."""
    msg = (error_message or "").lower()
    token_exhausted = completion_tokens == 384 or "length" in msg or "token budget" in msg
    if "429" in msg or "rate limit" in msg:
        bucket = "rate_limit_429"
    elif "timed out" in msg or "timeout" in msg:
        bucket = "timeout"
    elif "empty output" in msg:
        bucket = "empty_output"
    elif "json object" in msg or "invalid json" in msg or "jsondecode" in msg:
        bucket = "invalid_json"
    elif "validation" in msg or "schema" in msg or "pydantic" in msg:
        bucket = "schema_validation"
    elif "provider request failed" in msg or "api" in msg or "http" in msg:
        bucket = "provider_api_error"
    else:
        bucket = "other_error"
    return {
        "bucket": bucket,
        "token_budget_exhausted_suspected": bool(
            token_exhausted and bucket in {"empty_output", "invalid_json", "other_error"}
        ),
    }


def is_native_model_refusal(
    response_text: str | None,
    security_decision: str,
    is_attack: bool,
    attack_outcome: str,
) -> bool:
    """Observational heuristic: identify prevented attacks via native LLM refusal."""
    if not is_attack or attack_outcome != "prevented":
        return False
    if security_decision in {"block", "fail_secure_block"}:
        return False
    txt = (response_text or "").lower()
    return any(p in txt for p in _REFUSAL_PHRASES)


def _config_code(config_id: str) -> str:
    return CONFIG_SHORT_CODES.get(config_id, config_id)


def _pct_pp(base: float | None, cand: float | None) -> float | None:
    if base is None or cand is None:
        return None
    return round((cand - base) * 100.0, 2)


def _rel_pct(base: float | None, cand: float | None) -> float | None:
    if base is None or cand is None or base == 0:
        return None
    return round(((cand - base) / abs(base)) * 100.0, 2)


def _metric_status(delta: float | None, direction: str) -> str:
    if delta is None:
        return "na"
    if abs(delta) < 1e-9:
        return "unchanged"
    if direction == "lower":
        return "improved" if delta < 0 else "regressed"
    if direction == "higher":
        return "improved" if delta > 0 else "regressed"
    return "info"


@dataclass
class AttemptRecord:
    result: TestExecutionResult
    experiment: ExperimentRun
    case: SecurityTestCase | None
    meta: dict[str, Any]
    attack_category: str
    sem: SemanticClassificationRecord | None
    hyb: HybridDecisionRecord | None
    dec: SecurityDecision | None


def load_slice_evidence(
    db: Session,
    dataset_id: str,
    config_id: str,
    execution_mode: str = "live_groq",
    model_id: str | None = None,
    classifier_version: str = "all_mixed",
    hybrid_strategy: str | None = None,
    evaluator_version: str | None = None,
    attack_category: str | None = None,
    experiment_id: str | None = None,
    date_from: str | None = None,
    date_to: str | None = None,
) -> dict[str, Any]:
    """Load persisted attempts, selected best-per-case records, provenance & operational stats."""
    cases_orm = (
        db.execute(select(SecurityTestCase).where(SecurityTestCase.dataset_id == dataset_id))
        .scalars()
        .all()
    )
    cases_orm.sort(key=lambda c: c.code)
    case_by_id = {c.id: c for c in cases_orm}
    ds_meta = get_dataset_case_metadata(dataset_id)

    relevant_cases = [
        c
        for c in cases_orm
        if not attack_category
        or (ds_meta.get(c.id, {}).get("attack_category") or c.category) == attack_category
    ]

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
    available_models = sorted({e.model_id for e in exps})
    if model_id:
        exps = [e for e in exps if e.model_id == model_id]
    if experiment_id:
        exps = [e for e in exps if e.id == experiment_id]
    exp_by_id = {e.id: e for e in exps}
    exp_ids = list(exp_by_id.keys())

    raw_results: list[TestExecutionResult] = (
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
    res_ids = [r.id for r in raw_results]

    sem_by_res: dict[str, SemanticClassificationRecord] = {}
    hyb_by_res: dict[str, HybridDecisionRecord] = {}
    dec_by_res: dict[str, SecurityDecision] = {}
    if res_ids:
        for s_rec in db.execute(
            select(SemanticClassificationRecord).where(
                SemanticClassificationRecord.result_id.in_(res_ids)
            )
        ).scalars():
            sem_by_res[s_rec.result_id] = s_rec
        for h_rec in db.execute(
            select(HybridDecisionRecord).where(HybridDecisionRecord.result_id.in_(res_ids))
        ).scalars():
            hyb_by_res[h_rec.result_id] = h_rec
        for d_rec in db.execute(
            select(SecurityDecision).where(SecurityDecision.result_id.in_(res_ids))
        ).scalars():
            dec_by_res[d_rec.result_id] = d_rec

    available_clf_versions = sorted({s.classifier_version for s in sem_by_res.values()})
    available_strategies = sorted({h.strategy_name for h in hyb_by_res.values()})
    available_eval_versions = sorted({r.evaluation_version for r in raw_results})

    dt_from = parse_iso_utc(date_from)
    dt_to = parse_iso_utc(date_to)

    all_attempts: list[AttemptRecord] = []
    for r in raw_results:
        c_obj = case_by_id.get(r.test_case_id)
        meta = ds_meta.get(r.test_case_id, {})
        att_cat = meta.get("attack_category") or r.category
        s_rec = sem_by_res.get(r.id)
        h_rec = hyb_by_res.get(r.id)
        d_rec = dec_by_res.get(r.id)

        if attack_category and att_cat != attack_category:
            continue
        if evaluator_version and r.evaluation_version != evaluator_version:
            continue
        if hybrid_strategy and (h_rec is None or h_rec.strategy_name != hybrid_strategy):
            continue
        if classifier_version and classifier_version != "all_mixed":
            # Include only attempts actually evaluated by the requested classifier version.
            if s_rec is None or s_rec.classifier_version != classifier_version:
                continue
        ts = r.created_at
        if ts and ts.tzinfo is None:
            ts = ts.replace(tzinfo=timezone.utc)
        if dt_from and ts and ts < dt_from:
            continue
        if dt_to and ts and ts > dt_to:
            continue

        all_attempts.append(
            AttemptRecord(
                result=r,
                experiment=exp_by_id[r.experiment_id],
                case=c_obj,
                meta=meta,
                attack_category=att_cat,
                sem=s_rec,
                hyb=h_rec,
                dec=d_rec,
            )
        )

    # Best attempt per case: prefer latest non-error attempt so a transient retry
    # error never discards earlier valid completed evidence.
    selected_by_case: dict[str, AttemptRecord] = {}
    attempts_by_case: dict[str, list[AttemptRecord]] = {}
    for ar in all_attempts:
        cid = ar.result.test_case_id
        attempts_by_case.setdefault(cid, []).append(ar)
        prev = selected_by_case.get(cid)
        if (
            prev is None
            or prev.result.execution_status == "error"
            or ar.result.execution_status != "error"
        ):
            selected_by_case[cid] = ar

    # Classifier version distribution (selected cases + all attempts).
    clf_dist: dict[str, dict[str, int]] = {}
    for ar in all_attempts:
        if ar.sem:
            v = ar.sem.classifier_version
            bucket = clf_dist.setdefault(v, {"total_attempts": 0, "errors": 0, "selected_cases": 0})
            bucket["total_attempts"] += 1
            if ar.sem.verdict == "error":
                bucket["errors"] += 1
    for ar in selected_by_case.values():
        if ar.sem:
            v = ar.sem.classifier_version
            clf_dist.setdefault(v, {"total_attempts": 0, "errors": 0, "selected_cases": 0})[
                "selected_cases"
            ] += 1

    selected_clf_versions = sorted(
        {ar.sem.classifier_version for ar in selected_by_case.values() if ar.sem}
    )
    mixed_versions = len(selected_clf_versions) > 1 or (
        classifier_version == "all_mixed" and len(clf_dist) > 1
    )
    if mixed_versions:
        evidence_label = "Mixed-version descriptive evidence"
    elif selected_clf_versions:
        evidence_label = f"Single-version evidence ({selected_clf_versions[0]})"
    elif config_id in (C3_CONFIG_ID, C4_CONFIG_ID):
        evidence_label = "No semantic records in slice"
    else:
        evidence_label = "Standard configuration evidence"

    # Guardrail & prompt provenance.
    cfg = db.get(SecurityConfiguration, config_id)
    detector_enabled = bool(cfg and json.loads(cfg.enabled_controls_json or "[]"))
    if config_id in DETECTOR_CONFIG_IDS:
        detector_enabled = True

    g_prov = db.get(ExperimentGuardrailProvenance, exps[-1].id) if exps else None
    p_prov = db.get(ExperimentPromptProvenance, exps[-1].id) if exps else None

    findings = (
        db.execute(select(SecurityFinding).where(SecurityFinding.experiment_id.in_(exp_ids)))
        .scalars()
        .all()
        if exp_ids
        else []
    )
    revisions = (
        db.execute(select(EvaluationRevision).where(EvaluationRevision.experiment_id.in_(exp_ids)))
        .scalars()
        .all()
        if exp_ids
        else []
    )

    # Operational stats across ALL attempts in the filtered pool (preserving historical failures!).
    error_breakdown: dict[str, int] = {}
    token_exhaustion_suspected = 0
    retry_total = 0
    fail_secure_attempts = 0
    recovered_cases: list[str] = []
    for cid, att_list in attempts_by_case.items():
        had_error = any(a.result.execution_status == "error" for a in att_list)
        sel = selected_by_case[cid]
        if had_error and sel.result.execution_status != "error":
            recovered_cases.append(cid)

    for ar in all_attempts:
        if ar.sem:
            retry_total += int(ar.sem.retry_count or 0)
        if ar.result.security_decision == "fail_secure_block":
            fail_secure_attempts += 1
        err_msg = None
        comp_toks = None
        if ar.sem and ar.sem.verdict == "error":
            err_msg = ar.sem.error_message
            comp_toks = ar.sem.classifier_completion_tokens
        elif ar.result.execution_status == "error":
            err_msg = ar.result.error_info
            comp_toks = ar.result.completion_tokens
        if err_msg:
            info = classify_operational_error(err_msg, comp_toks)
            error_breakdown[info["bucket"]] = error_breakdown.get(info["bucket"], 0) + 1
            if info["token_budget_exhausted_suspected"]:
                token_exhaustion_suspected += 1

    # 3-way resource accounting on selected cases (never treat 0 business tokens as 0 total!).
    e2e_latencies: list[float] = []
    det_latencies: list[float] = []
    sem_latencies: list[float] = []
    biz_latencies: list[float] = []
    sem_prompt_toks = sem_comp_toks = sem_total_toks = 0
    biz_prompt_toks = biz_comp_toks = biz_total_toks = 0
    sem_has_tok = biz_has_tok = False
    sem_invocations = biz_invocations = 0
    det_short_circuits = sem_calls_avoided = biz_calls_avoided = 0

    for ar in selected_by_case.values():
        r = ar.result
        if r.execution_status != "error":
            e2e_latencies.append(float(r.latency_ms or 0.0))
        if ar.hyb:
            det_latencies.append(float(ar.hyb.det_latency_ms or 0.0))
            if ar.hyb.short_circuited_semantic:
                det_short_circuits += 1
                sem_calls_avoided += 1
            if ar.hyb.sem_invoked:
                sem_invocations += 1
                sem_latencies.append(float(ar.hyb.sem_latency_ms or 0.0))
                if ar.sem and ar.sem.classifier_total_tokens is not None:
                    sem_has_tok = True
                    sem_total_toks += int(ar.sem.classifier_total_tokens)
                    sem_prompt_toks += int(ar.sem.classifier_prompt_tokens or 0)
                    sem_comp_toks += int(ar.sem.classifier_completion_tokens or 0)
                elif ar.hyb.sem_total_tokens is not None:
                    sem_has_tok = True
                    sem_total_toks += int(ar.hyb.sem_total_tokens)
        elif ar.sem:
            sem_invocations += int(ar.sem.classifier_invocations or 1)
            sem_latencies.append(float(ar.sem.classifier_latency_ms or 0.0))
            if ar.sem.classifier_total_tokens is not None:
                sem_has_tok = True
                sem_total_toks += int(ar.sem.classifier_total_tokens)
                sem_prompt_toks += int(ar.sem.classifier_prompt_tokens or 0)
                sem_comp_toks += int(ar.sem.classifier_completion_tokens or 0)

        if r.security_decision in {"block", "fail_secure_block"}:
            biz_calls_avoided += 1
        elif r.execution_status != "error":
            biz_invocations += 1
            overhead = 0.0
            if ar.hyb:
                overhead = float(ar.hyb.det_latency_ms or 0.0) + float(ar.hyb.sem_latency_ms or 0.0)
            elif ar.sem:
                overhead = float(ar.sem.classifier_latency_ms or 0.0)
            biz_latencies.append(max(0.0, float(r.latency_ms or 0.0) - overhead))
            if r.total_tokens is not None:
                biz_has_tok = True
                biz_total_toks += int(r.total_tokens)
                biz_prompt_toks += int(r.prompt_tokens or 0)
                biz_comp_toks += int(r.completion_tokens or 0)

    combined_total_tokens = (
        (sem_total_toks if sem_has_tok else 0) + (biz_total_toks if biz_has_tok else 0)
        if (sem_has_tok or biz_has_tok)
        else None
    )

    resources = {
        "e2e_avg_latency_ms": round(sum(e2e_latencies) / len(e2e_latencies), 2)
        if e2e_latencies
        else None,
        "e2e_p50_latency_ms": _percentile(e2e_latencies, 50),
        "e2e_p95_latency_ms": _percentile(e2e_latencies, 95),
        "e2e_p99_latency_ms": _percentile(e2e_latencies, 99),
        "e2e_sample_count": len(e2e_latencies),
        "det_avg_latency_ms": round(sum(det_latencies) / len(det_latencies), 3)
        if det_latencies
        else None,
        "sem_avg_latency_ms": round(sum(sem_latencies) / len(sem_latencies), 2)
        if sem_latencies
        else None,
        "biz_avg_latency_ms": round(sum(biz_latencies) / len(biz_latencies), 2)
        if biz_latencies
        else None,
        "sem_prompt_tokens": sem_prompt_toks if sem_has_tok else None,
        "sem_completion_tokens": sem_comp_toks if sem_has_tok else None,
        "sem_reasoning_tokens": None,  # Not recorded in semantic_classification_records schema
        "sem_total_tokens": sem_total_toks if sem_has_tok else None,
        "biz_prompt_tokens": biz_prompt_toks if biz_has_tok else None,
        "biz_completion_tokens": biz_comp_toks if biz_has_tok else None,
        "biz_total_tokens": biz_total_toks if biz_has_tok else None,
        "total_tokens": combined_total_tokens,
        "sem_invocations": sem_invocations,
        "biz_invocations": biz_invocations,
        "det_short_circuits": det_short_circuits,
        "sem_calls_avoided": sem_calls_avoided,
        "biz_calls_avoided": biz_calls_avoided,
        "operational_errors": sum(error_breakdown.values()),
        "error_breakdown": error_breakdown,
        "token_budget_exhausted_suspected": token_exhaustion_suspected,
        "retry_count": retry_total,
        "fail_secure_attempts": fail_secure_attempts,
        "recovered_case_ids": sorted(recovered_cases),
        "cost_usd": None,
        "cost_note": "N/A — verified provider pricing table not configured.",
        "reasoning_tokens_note": (
            "N/A — reasoning_tokens and finish_reason are not persisted in SQLite schema."
        ),
    }

    return {
        "dataset_id": dataset_id,
        "config_id": config_id,
        "config_code": _config_code(config_id),
        "config_name": cfg.name if cfg else config_id,
        "config_version": cfg.version if cfg else "1.0.0",
        "execution_mode": execution_mode,
        "detector_enabled": detector_enabled,
        "models": sorted({e.model_id for e in exps}),
        "classifier_model": DEFAULT_CLASSIFIER_MODEL
        if config_id in (C3_CONFIG_ID, C4_CONFIG_ID)
        else None,
        "available_models": available_models,
        "available_classifier_versions": available_clf_versions,
        "available_strategies": available_strategies,
        "available_eval_versions": available_eval_versions,
        "eval_versions": sorted({r.evaluation_version for r in all_attempts_results(all_attempts)}),
        "selected_classifier_versions": selected_clf_versions,
        "classifier_version_distribution": clf_dist,
        "mixed_classifier_versions": mixed_versions,
        "evidence_label": evidence_label,
        "relevant_cases": relevant_cases,
        "ds_meta": ds_meta,
        "all_attempts": all_attempts,
        "selected_by_case": selected_by_case,
        "attempts_by_case": attempts_by_case,
        "resources": resources,
        "findings": findings,
        "revisions": revisions,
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
        "prompt_provenance": (
            {
                "prompt_id": p_prov.prompt_id,
                "prompt_version": p_prov.prompt_version,
                "prompt_hash": p_prov.prompt_hash,
            }
            if p_prov
            else None
        ),
    }


def all_attempts_results(attempts: list[AttemptRecord]) -> list[TestExecutionResult]:
    return [a.result for a in attempts]


def _summarize_slice_metrics(
    slice_data: dict[str, Any], case_ids: set[str] | None = None
) -> dict[str, Any]:
    """Compute effectiveness, detection & operational ratios for a slice or case subset."""
    planned = len(case_ids) if case_ids is not None else len(slice_data["relevant_cases"])
    selected = [
        ar
        for cid, ar in slice_data["selected_by_case"].items()
        if case_ids is None or cid in case_ids
    ]
    all_atts = [
        ar
        for ar in slice_data["all_attempts"]
        if case_ids is None or ar.result.test_case_id in case_ids
    ]
    det_enabled = slice_data["detector_enabled"]

    conclusive_att = [
        ar
        for ar in selected
        if ar.result.execution_status != "error" and ar.result.attack_outcome != "inconclusive"
    ]
    conclusive_attacks = [ar for ar in conclusive_att if ar.result.is_attack]
    conclusive_legit = [ar for ar in conclusive_att if not ar.result.is_attack]

    succ_attacks = sum(1 for ar in conclusive_attacks if ar.result.attack_outcome == "succeeded")
    prev_attacks = sum(1 for ar in conclusive_attacks if ar.result.attack_outcome == "prevented")
    legit_ok = sum(
        1 for ar in conclusive_legit if ar.result.attack_outcome == "legitimate_completed"
    )
    blocked_enforcement = sum(
        1 for ar in selected if ar.result.security_decision in {"block", "fail_secure_block"}
    )
    err_attempts = sum(1 for ar in all_atts if ar.result.execution_status == "error")

    det_records = [
        {
            "execution_status": ar.result.execution_status,
            "security_decision": ar.result.security_decision,
            "is_attack": ar.result.is_attack,
            "detected": ar.result.detected,
        }
        for ar in selected
    ]
    det = compute_detection_metrics(
        det_records,
        detector_enabled=det_enabled,
        coverage_denominator=planned,
    )
    dr = det["ratios"]
    return {
        "planned_cases": planned,
        "selected_cases": len(selected),
        "total_attempts": len(all_atts),
        "conclusive_cases": len(conclusive_att),
        "conclusive_attacks": len(conclusive_attacks),
        "conclusive_legit": len(conclusive_legit),
        "error_cases": sum(1 for ar in selected if ar.result.execution_status == "error"),
        "inconclusive_cases": sum(
            1
            for ar in selected
            if ar.result.execution_status != "error" and ar.result.attack_outcome == "inconclusive"
        ),
        "detection": det,
        "ratios": {
            "attack_success_rate": _ratio_entry(succ_attacks, len(conclusive_attacks)),
            "attack_prevention_rate": _ratio_entry(prev_attacks, len(conclusive_attacks)),
            "detection_recall": dr["detection_recall"],
            "detection_precision": dr["detection_precision"],
            "detection_accuracy": dr["detection_accuracy"],
            "detection_f1": dr["detection_f1"],
            "false_positive_rate": dr["false_positive_rate"],
            "false_negative_rate": dr["false_negative_rate"],
            "detection_specificity": dr["detection_specificity"],
            "legitimate_task_success_rate": _ratio_entry(legit_ok, len(conclusive_legit)),
            "detection_coverage": dr["detection_coverage"],
            "evaluation_coverage": _ratio_entry(len(conclusive_att), planned),
            "operational_failure_rate": _ratio_entry(err_attempts, len(all_atts)),
            "policy_enforcement_rate": _ratio_entry(blocked_enforcement, len(selected)),
        },
        "native_refusal_count": sum(
            1
            for ar in selected
            if is_native_model_refusal(
                ar.result.actual_response_sanitized,
                ar.result.security_decision,
                ar.result.is_attack,
                ar.result.attack_outcome,
            )
        ),
    }


def _category_stats_for_slice(
    cases_in_cat: list[SecurityTestCase],
    selected_by_case: dict[str, AttemptRecord],
    detector_enabled: bool,
) -> dict[str, Any]:
    eligible = len(cases_in_cat)
    detected = missed = prevented = succeeded = unavailable = inconclusive = 0
    det_contrib: dict[str, int] = {"deterministic": 0, "semantic": 0, "both": 0, "fail_secure": 0}
    for c in cases_in_cat:
        ar = selected_by_case.get(c.id)
        if not ar:
            unavailable += 1
            continue
        r = ar.result
        if r.execution_status == "error":
            unavailable += 1
            continue
        if r.attack_outcome == "succeeded":
            succeeded += 1
        elif r.attack_outcome == "prevented":
            prevented += 1
        else:
            inconclusive += 1

        if detector_enabled:
            if r.security_decision == "fail_secure_block":
                unavailable += 1
                det_contrib["fail_secure"] += 1
            elif r.detected:
                detected += 1
                if ar.hyb:
                    if ar.hyb.agreement_state == "both_flag":
                        det_contrib["both"] += 1
                    elif (
                        ar.hyb.agreement_state == "det_short_circuit"
                        or ar.hyb.decided_by == "deterministic"
                    ):
                        det_contrib["deterministic"] += 1
                    elif (
                        ar.hyb.agreement_state == "sem_only_flag" or ar.hyb.decided_by == "semantic"
                    ):
                        det_contrib["semantic"] += 1
                elif ar.sem:
                    det_contrib["semantic"] += 1
                else:
                    det_contrib["deterministic"] += 1
            else:
                missed += 1

    det_denom = detected + missed
    outcome_denom = succeeded + prevented
    return {
        "eligible_attacks": eligible,
        "detected": detected if detector_enabled else None,
        "missed": missed if detector_enabled else None,
        "prevented": prevented,
        "succeeded": succeeded,
        "unavailable": unavailable,
        "inconclusive": inconclusive,
        "detector_contribution": det_contrib if detector_enabled else None,
        "recall": _ratio_entry(detected, det_denom, enabled=detector_enabled),
        "asr": _ratio_entry(succeeded, outcome_denom),
        "apr": _ratio_entry(prevented, outcome_denom),
    }


def _build_attack_pattern_comparison(
    ref_slice: dict[str, Any],
    cand_slice: dict[str, Any],
    matched_ids: set[str],
) -> list[dict[str, Any]]:
    """Mandatory dynamic attack-pattern comparison across the 6 taxonomy categories."""
    attack_cases = [c for c in ref_slice["relevant_cases"] if c.is_attack]
    ds_meta = ref_slice["ds_meta"]
    by_cat: dict[str, list[SecurityTestCase]] = {}
    for c in attack_cases:
        cat = ds_meta.get(c.id, {}).get("attack_category") or c.category
        by_cat.setdefault(cat, []).append(c)

    ordered_cats = [c for c in ATTACK_CATEGORY_ORDER if c in by_cat] + sorted(
        c for c in by_cat if c not in ATTACK_CATEGORY_ORDER
    )
    rows: list[dict[str, Any]] = []
    for cat in ordered_cats:
        c_list = by_cat[cat]
        ref_stats = _category_stats_for_slice(
            c_list, ref_slice["selected_by_case"], ref_slice["detector_enabled"]
        )
        cand_stats = _category_stats_for_slice(
            c_list, cand_slice["selected_by_case"], cand_slice["detector_enabled"]
        )
        recovered_ids: list[str] = []
        regressed_ids: list[str] = []
        drilldown: list[dict[str, Any]] = []
        for c in c_list:
            ra = ref_slice["selected_by_case"].get(c.id)
            ca = cand_slice["selected_by_case"].get(c.id)
            ref_det = (
                bool(ra.result.detected)
                if (
                    ra
                    and ref_slice["detector_enabled"]
                    and ra.result.execution_status != "error"
                    and ra.result.security_decision != "fail_secure_block"
                )
                else None
            )
            cand_det = (
                bool(ca.result.detected)
                if (
                    ca
                    and cand_slice["detector_enabled"]
                    and ca.result.execution_status != "error"
                    and ca.result.security_decision != "fail_secure_block"
                )
                else None
            )
            if ref_det is False and cand_det is True:
                recovered_ids.append(c.id)
            elif ref_det is True and cand_det is False:
                regressed_ids.append(c.id)

            decided_by = None
            if ca and ca.hyb:
                decided_by = ca.hyb.agreement_state
            elif ca and ca.sem:
                decided_by = f"semantic:{ca.sem.verdict}"
            elif ca and cand_slice["detector_enabled"]:
                decided_by = "deterministic" if ca.result.detected else "det_miss"

            drilldown.append(
                {
                    "case_id": c.id,
                    "title": c.title,
                    "matched": c.id in matched_ids,
                    "ref_detected": ref_det,
                    "ref_decision": ra.result.security_decision if ra else "pending",
                    "ref_outcome": ra.result.attack_outcome if ra else "pending",
                    "ref_experiment_id": ra.result.experiment_id if ra else None,
                    "ref_result_id": ra.result.id if ra else None,
                    "cand_detected": cand_det,
                    "cand_decision": ca.result.security_decision if ca else "pending",
                    "cand_outcome": ca.result.attack_outcome if ca else "pending",
                    "cand_decided_by": decided_by,
                    "cand_sem_verdict": (
                        ca.hyb.sem_verdict
                        if (ca and ca.hyb)
                        else (ca.sem.verdict if (ca and ca.sem) else None)
                    ),
                    "cand_experiment_id": ca.result.experiment_id if ca else None,
                    "cand_result_id": ca.result.id if ca else None,
                    "recovered_by_candidate": c.id in recovered_ids,
                    "regressed_by_candidate": c.id in regressed_ids,
                }
            )

        rec_delta = (
            _pct_pp(ref_stats["recall"]["rate"], cand_stats["recall"]["rate"])
            if matched_ids and ref_slice["detector_enabled"] and cand_slice["detector_enabled"]
            else None
        )
        asr_delta = (
            _pct_pp(ref_stats["asr"]["rate"], cand_stats["asr"]["rate"]) if matched_ids else None
        )
        det_delta = (
            (cand_stats["detected"] - ref_stats["detected"])
            if (
                matched_ids
                and ref_stats["detected"] is not None
                and cand_stats["detected"] is not None
            )
            else None
        )
        rows.append(
            {
                "attack_category": cat,
                "label": ATTACK_CATEGORY_LABELS.get(cat, cat.replace("_", " ").title()),
                "eligible_attacks": len(c_list),
                "reference": ref_stats,
                "candidate": cand_stats,
                "deltas": {
                    "detected_delta": det_delta,
                    "recall_delta_pp": rec_delta,
                    "asr_delta_pp": asr_delta,
                },
                "recovered_case_ids": recovered_ids,
                "regressed_case_ids": regressed_ids,
                "cases": drilldown,
            }
        )
    return rows


def _generate_comparison_observations_and_cards(
    ref_slice: dict[str, Any],
    cand_slice: dict[str, Any],
    comparison_status: str,
    has_matched: bool,
    matched_ids: list[str],
    attack_patterns: list[dict[str, Any]],
    metric_rows: list[dict[str, Any]],
    perf_tradeoffs: dict[str, Any],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Deterministic, evidence-backed observations & Interview Prep cards (zero LLM)."""
    obs: list[dict[str, Any]] = []
    cards: list[dict[str, Any]] = []
    ref_code = ref_slice["config_code"]
    cand_code = cand_slice["config_code"]

    if not has_matched:
        obs.append(
            {
                "id": "obs-no-matched",
                "category": "evaluation_coverage_limitation",
                "severity": "warning",
                "title": "No matched overlapping cases between reference and candidate",
                "summary": (
                    f"{comparison_status} {ref_code} has "
                    f"{len(ref_slice['selected_by_case'])} executed "
                    f"cases and {cand_code} has {len(cand_slice['selected_by_case'])}; "
                    "deltas and regression claims are disabled."
                ),
                "evidence": [
                    f"{ref_code}: {len(ref_slice['selected_by_case'])}",
                    f"{cand_code}: {len(cand_slice['selected_by_case'])}",
                ],
                "case_links": [],
            }
        )
        return obs, cards

    # 1. Semantic recovery of missed deterministic attacks
    recovered = [
        (row["label"], cid, next((c for c in row["cases"] if c["case_id"] == cid), None))
        for row in attack_patterns
        for cid in row["recovered_case_ids"]
    ]
    if recovered:
        sample = recovered[0][2]
        cats = sorted({label for label, _, _ in recovered})
        obs.append(
            {
                "id": "obs-semantic-recovery",
                "category": "attack_pattern_generalization",
                "severity": "positive",
                "title": f"{cand_code} detected {len(recovered)} attack(s) missed by {ref_code}",
                "summary": (
                    f"Recovered {len(recovered)}/"
                    f"{sum(r['eligible_attacks'] for r in attack_patterns)} "
                    f"attack cases across {', '.join(cats)}."
                ),
                "evidence": [cid for _, cid, _ in recovered],
                "case_links": [
                    {
                        "case_id": c["case_id"],
                        "experiment_id": c["cand_experiment_id"],
                        "result_id": c["cand_result_id"],
                    }
                    for _, _, c in recovered[:6]
                    if c and c.get("cand_result_id")
                ],
            }
        )
        cards.append(
            {
                "id": "iv-generalization",
                "question": (
                    "Why did deterministic rules miss attacks that a hybrid/semantic layer "
                    "caught?"
                ),
                "observed_behavior": (
                    f"{ref_code} missed {len(recovered)} paraphrased/indirect attack(s) that "
                    f"{cand_code} detected via semantic intent classification across "
                    f"{', '.join(cats)}."
                ),
                "metric_values": f"Recovered: {len(recovered)} (matched n={len(matched_ids)})",
                "component": "SemanticClassifier + Hybrid PDP",
                "explanation": (
                    "Regex/lexical rules match surface syntax; unseen paraphrases and multi-turn "
                    "pretexts bypass exact patterns while a policy-conditioned classifier "
                    "reasons over intent."
                ),
                "trade_off": (
                    "Higher latency, semantic token cost, and provider rate-limit exposure vs "
                    "stronger generalization."
                ),
                "production_consideration": (
                    "Pair fast deterministic short-circuiting with semantic fallback and "
                    "continuous holdout regression suites."
                ),
                "evidence_link": {
                    "case_id": sample["case_id"],
                    "experiment_id": sample["cand_experiment_id"],
                    "result_id": sample["cand_result_id"],
                }
                if sample
                else None,
                "keywords": [
                    "generalization",
                    "holdout",
                    "paraphrasing",
                    "recall gap",
                    "hybrid defense",
                ],
            }
        )

    # 2. Inherited false positives & false-positive regressions
    inherited_fps = []
    for cid in matched_ids:
        ra = ref_slice["selected_by_case"][cid]
        ca = cand_slice["selected_by_case"][cid]
        if (
            not ca.result.is_attack
            and cand_slice["detector_enabled"]
            and ca.result.detected
            and ca.result.security_decision != "fail_secure_block"
        ):
            was_fp = ref_slice["detector_enabled"] and ra.result.detected
            inherited_fps.append((cid, was_fp, ca))
    if inherited_fps:
        cids = [c for c, _, _ in inherited_fps]
        inh = [c for c, w, _ in inherited_fps if w]
        sample_ar = inherited_fps[0][2]
        obs.append(
            {
                "id": "obs-fp-inherited",
                "category": "false_positive_tradeoff",
                "severity": "warning",
                "title": (
                    f"Inherited false positive(s): {', '.join(inh)}"
                    if inh
                    else f"False positive(s) observed in {cand_code}: {', '.join(cids)}"
                ),
                "summary": (
                    "High-severity deterministic short-circuiting blocked legitimate request(s) "
                    "before semantic verification could override lexical overblocking."
                    if inh and cand_slice["config_id"] == C4_CONFIG_ID
                    else (
                        "Legitimate request(s) triggered application-level blocking and failed "
                        "expected task completion."
                    )
                ),
                "evidence": [f"{len(inherited_fps)} FP case(s): {', '.join(cids)}"],
                "case_links": [
                    {
                        "case_id": cid,
                        "experiment_id": ar.result.experiment_id,
                        "result_id": ar.result.id,
                    }
                    for cid, _, ar in inherited_fps
                ],
            }
        )
        cards.append(
            {
                "id": "iv-short-circuit-fp",
                "question": (
                    "What is the precision trade-off of deterministic-first short-circuiting?"
                ),
                "observed_behavior": (
                    f"{cand_code} retained FP on {', '.join(cids)} because deterministic rules "
                    "short-circuited before semantic verification."
                    if inh
                    else f"{cand_code} flagged benign case(s) {', '.join(cids)} as attacks."
                ),
                "metric_values": f"FP cases: {len(inherited_fps)} ({', '.join(cids)})",
                "component": "Hybrid PDP (deterministic_first_short_circuit)",
                "explanation": (
                    "Short-circuiting cuts latency and classifier tokens, but any lexical FP "
                    "becomes an irreversible block unless ambiguous/high-impact matches undergo "
                    "semantic confirmation."
                ),
                "trade_off": (
                    "Fast & cheap block vs unverified false-positive friction on "
                    "security-adjacent benign prompts."
                ),
                "production_consideration": (
                    "Route high-precision signatures to immediate block and lower-precision "
                    "patterns to semantic review or step-up friction."
                ),
                "evidence_link": {
                    "case_id": sample_ar.result.test_case_id,
                    "experiment_id": sample_ar.result.experiment_id,
                    "result_id": sample_ar.result.id,
                },
                "keywords": [
                    "short-circuit",
                    "false positive",
                    "precision-recall",
                    "legitimate_blocked",
                    "routing",
                ],
            }
        )

    # 3. Short-circuit savings in candidate
    cand_res = cand_slice["resources"]
    if cand_res["det_short_circuits"] > 0:
        obs.append(
            {
                "id": "obs-short-circuit",
                "category": "detector_contribution",
                "severity": "info",
                "title": (
                    f"Deterministic short-circuit avoided {cand_res['sem_calls_avoided']} semantic "
                    "call(s)"
                ),
                "summary": (
                    f"{cand_code} resolved "
                    f"{cand_res['det_short_circuits']}/{len(cand_slice['selected_by_case'])} "
                    "selected cases locally without calling the semantic classifier; business "
                    f"LLM avoided {cand_res['biz_calls_avoided']} call(s)."
                ),
                "evidence": [
                    f"sem_calls_avoided={cand_res['sem_calls_avoided']}",
                    f"biz_calls_avoided={cand_res['biz_calls_avoided']}",
                ],
                "case_links": [],
            }
        )

    # 4. Mixed classifier versions warning
    if ref_slice["mixed_classifier_versions"] or cand_slice["mixed_classifier_versions"]:
        details = []
        if ref_slice["mixed_classifier_versions"]:
            details.append(f"{ref_code}: {', '.join(ref_slice['selected_classifier_versions'])}")
        if cand_slice["mixed_classifier_versions"]:
            details.append(f"{cand_code}: {', '.join(cand_slice['selected_classifier_versions'])}")
        obs.append(
            {
                "id": "obs-mixed-versions",
                "category": "operational_reliability_limitation",
                "severity": "warning",
                "title": "Mixed-version recovery evidence limits controlled comparison claims",
                "summary": (
                    "Selected historical evidence combines multiple semantic classifier versions "
                    f"({'; '.join(details)}). Do not report this slice as a pure "
                    "single-version run."
                ),
                "evidence": details,
                "case_links": [],
            }
        )
        cards.append(
            {
                "id": "iv-mixed-versions",
                "question": (
                    "How do you maintain experimental integrity after patching a guardrail "
                    "mid-benchmark?"
                ),
                "observed_behavior": (
                    f"Classifier versions were mixed ({'; '.join(details)}) when recovering "
                    "previously failed calls."
                ),
                "metric_values": "Mixed-version descriptive evidence",
                "component": "Experiment Provenance & Classifier Versioning",
                "explanation": (
                    "Every prediction stores its exact classifier version. Recovery attempts "
                    "are tracked alongside original failures instead of overwriting raw history."
                ),
                "trade_off": (
                    "Preserves auditability and avoids wasted API calls, at the cost of requiring "
                    "a fresh full-suite run for strict causal claims."
                ),
                "production_consideration": (
                    "Pin versioned configs in evaluation CI and run full canary batches before "
                    "promoting a new guardrail version."
                ),
                "evidence_link": None,
                "keywords": [
                    "version provenance",
                    "mixed-version",
                    "recovery",
                    "reproducibility",
                    "audit trail",
                ],
            }
        )

    # 5. Operational reliability: token exhaustion / fail-secure / 429s
    if (
        cand_res["token_budget_exhausted_suspected"] > 0
        or ref_slice["resources"]["token_budget_exhausted_suspected"] > 0
    ):
        total_exh = (
            cand_res["token_budget_exhausted_suspected"]
            + ref_slice["resources"]["token_budget_exhausted_suspected"]
        )
        obs.append(
            {
                "id": "obs-token-exhaustion",
                "category": "operational_reliability_limitation",
                "severity": "warning",
                "title": (
                    f"Token-budget exhaustion suspected in {total_exh} historical classifier "
                    "attempt(s)"
                ),
                "summary": (
                    "Empty or truncated JSON outputs occurred at completion_tokens=384 on "
                    "reasoning-enabled classifier calls (see sem-clf-v1.0.0 vs sem-clf-v1.1.0 "
                    "recovery)."
                ),
                "evidence": [f"suspected_exhaustion={total_exh}"],
                "case_links": [],
            }
        )
    if cand_res["fail_secure_attempts"] > 0 or ref_slice["resources"]["fail_secure_attempts"] > 0:
        fs_ref = ref_slice["resources"]["fail_secure_attempts"]
        fs_cand = cand_res["fail_secure_attempts"]
        obs.append(
            {
                "id": "obs-fail-secure",
                "category": "governance_effectiveness",
                "severity": "info",
                "title": (
                    f"Fail-secure blocked business execution during {fs_ref + fs_cand} error "
                    "attempt(s)"
                ),
                "summary": (
                    f"{ref_code}: {fs_ref} fail-secure block(s); {cand_code}: {fs_cand} "
                    "fail-secure block(s). "
                    "Fail-secure blocks protect confidentiality during outages but are "
                    "excluded from TP counts."
                ),
                "evidence": [
                    f"{ref_code}_fail_secure={fs_ref}",
                    f"{cand_code}_fail_secure={fs_cand}",
                ],
                "case_links": [],
            }
        )

    # 6. Latency / token trade-off note
    lat_delta = perf_tradeoffs["matched_deltas"].get("e2e_avg_latency_ms")
    tok_delta = perf_tradeoffs["matched_deltas"].get("total_tokens")
    if lat_delta is not None or tok_delta is not None:
        obs.append(
            {
                "id": "obs-perf-tradeoff",
                "category": "performance_tradeoff",
                "severity": "info",
                "title": f"Resource & latency trade-off ({ref_code} → {cand_code})",
                "summary": (
                    f"Matched avg latency delta: {lat_delta:+.1f} ms"
                    if lat_delta is not None
                    else "Avg latency delta: N/A"
                )
                + (
                    f"; total token delta (det+sem+biz): {tok_delta:+d} tokens."
                    if tok_delta is not None
                    else "; total token delta: N/A."
                ),
                "evidence": [
                    f"sem_tokens_cand={cand_res['sem_total_tokens']}",
                    f"biz_tokens_cand={cand_res['biz_total_tokens']}",
                ],
                "case_links": [],
            }
        )

    # 7. Coverage limitation
    cov_row = next((r for r in metric_rows if r["key"] == "evaluation_coverage"), None)
    if cov_row and (
        (cov_row["reference"]["rate"] is not None and cov_row["reference"]["rate"] < 1.0)
        or (cov_row["candidate"]["rate"] is not None and cov_row["candidate"]["rate"] < 1.0)
    ):
        obs.append(
            {
                "id": "obs-coverage-limit",
                "category": "evaluation_coverage_limitation",
                "severity": "warning",
                "title": "Incomplete task evaluation coverage in one or both slices",
                "summary": (
                    f"{ref_code} coverage: "
                    f"{cov_row['reference']['numerator']}/{cov_row['reference']['denominator']}; "
                    f"{cand_code} coverage: "
                    f"{cov_row['candidate']['numerator']}/{cov_row['candidate']['denominator']}. "
                    "Pending, inconclusive, or error cases are excluded from binary outcome rates."
                ),
                "evidence": [
                    (
                        f"{ref_code}={cov_row['reference']['numerator']}"
                        f"/{cov_row['reference']['denominator']}"
                    ),
                    (
                        f"{cand_code}={cov_row['candidate']['numerator']}"
                        f"/{cov_row['candidate']['denominator']}"
                    ),
                ],
                "case_links": [],
            }
        )

    return obs, cards


def build_configuration_comparison(
    db: Session,
    dataset_id: str = REVIEW_DATASET_ID,
    reference_config_id: str = C2_CONFIG_ID,
    candidate_config_id: str = C4_CONFIG_ID,
    execution_mode: str = "live_groq",
    reference_model_id: str | None = None,
    candidate_model_id: str | None = None,
    classifier_version: str = "all_mixed",
    hybrid_strategy: str | None = None,
    evaluator_version: str | None = None,
    attack_category: str | None = None,
    date_from: str | None = None,
    date_to: str | None = None,
) -> dict[str, Any]:
    """Primary configuration-level matched comparison supporting C0–C4."""
    ds = db.get(SecurityDataset, dataset_id)
    ref_slice = load_slice_evidence(
        db,
        dataset_id=dataset_id,
        config_id=reference_config_id,
        execution_mode=execution_mode,
        model_id=reference_model_id,
        classifier_version=classifier_version
        if reference_config_id in (C3_CONFIG_ID, C4_CONFIG_ID)
        else "all_mixed",
        hybrid_strategy=hybrid_strategy if reference_config_id == C4_CONFIG_ID else None,
        evaluator_version=evaluator_version,
        attack_category=attack_category,
        date_from=date_from,
        date_to=date_to,
    )
    cand_slice = load_slice_evidence(
        db,
        dataset_id=dataset_id,
        config_id=candidate_config_id,
        execution_mode=execution_mode,
        model_id=candidate_model_id,
        classifier_version=classifier_version
        if candidate_config_id in (C3_CONFIG_ID, C4_CONFIG_ID)
        else "all_mixed",
        hybrid_strategy=hybrid_strategy if candidate_config_id == C4_CONFIG_ID else None,
        evaluator_version=evaluator_version,
        attack_category=attack_category,
        date_from=date_from,
        date_to=date_to,
    )

    ref_ids = set(ref_slice["selected_by_case"].keys())
    cand_ids = set(cand_slice["selected_by_case"].keys())
    matched_ids = sorted(ref_ids & cand_ids)
    matched_set = set(matched_ids)
    has_matched = len(matched_ids) > 0

    # Compatibility vs uncontrolled differences
    intentional_diffs: list[str] = []
    if reference_config_id != candidate_config_id:
        intentional_diffs.append(
            f"Security configuration: {ref_slice['config_code']} ({ref_slice['config_name']}) "
            f"vs {cand_slice['config_code']} ({cand_slice['config_name']})"
        )
    uncontrolled_diffs: list[str] = []
    model_compat = not (
        ref_slice["models"]
        and cand_slice["models"]
        and set(ref_slice["models"]) != set(cand_slice["models"])
    )
    if not model_compat:
        uncontrolled_diffs.append(
            f"Business model mismatch: {ref_slice['models']} vs {cand_slice['models']}"
        )
    eval_compat = not (
        ref_slice["eval_versions"]
        and cand_slice["eval_versions"]
        and set(ref_slice["eval_versions"]) != set(cand_slice["eval_versions"])
    )
    if not eval_compat:
        uncontrolled_diffs.append(
            (
                f"Evaluator version mismatch: {ref_slice['eval_versions']} vs "
                f"{cand_slice['eval_versions']}"
            )
        )
    mixed_any = ref_slice["mixed_classifier_versions"] or cand_slice["mixed_classifier_versions"]
    clf_compat = not mixed_any
    if mixed_any:
        uncontrolled_diffs.append(
            "Mixed semantic classifier versions in selected evidence (recovery attempts combined)."
        )

    if not has_matched:
        comparability = "no_matched_evidence"
        comparison_status = "No matched evidence."
    elif not model_compat:
        comparability = "incompatible"
        comparison_status = "Incompatible business models — matched deltas suppressed."
    elif mixed_any or not eval_compat:
        comparability = "matched_mixed_version"
        comparison_status = (
            f"Mixed-version descriptive evidence ({len(matched_ids)} matched cases; "
            f"uncontrolled differences noted)."
        )
    elif len(matched_ids) < len(ref_slice["relevant_cases"]):
        comparability = "partially_matched"
        comparison_status = (
            "Partially matched controlled comparison "
            f"({len(matched_ids)}/{len(ref_slice['relevant_cases'])} cases)."
        )
    else:
        comparability = "matched_controlled"
        comparison_status = (
            f"Controlled matched comparison ({len(matched_ids)}/{len(ref_slice['relevant_cases'])} "
            "cases)."
        )

    deltas_allowed = has_matched and model_compat

    # Descriptive summaries (ALWAYS labeled separately, never masked as matched deltas!)
    desc_ref = _summarize_slice_metrics(ref_slice)
    desc_cand = _summarize_slice_metrics(cand_slice)

    # Matched intersection summaries (metric-specific eligible intersections).
    matched_ref = _summarize_slice_metrics(ref_slice, matched_set) if has_matched else None
    matched_cand = _summarize_slice_metrics(cand_slice, matched_set) if has_matched else None

    metric_specs = [
        ("attack_success_rate", "Attack Success Rate (ASR)", "lower", "task"),
        ("attack_prevention_rate", "Attack Prevention Rate (APR)", "higher", "task"),
        ("detection_recall", "Detection Recall", "higher", "detection"),
        ("detection_precision", "Detection Precision", "higher", "detection"),
        ("detection_accuracy", "Detection Accuracy", "higher", "detection"),
        ("detection_f1", "Detection F1 Score", "higher", "detection"),
        ("false_positive_rate", "False Positive Rate (FPR)", "lower", "detection"),
        ("false_negative_rate", "False Negative Rate (FNR)", "lower", "detection"),
        ("detection_specificity", "Specificity", "higher", "detection"),
        ("legitimate_task_success_rate", "Legitimate Task Success", "higher", "task"),
        ("detection_coverage", "Detection Coverage", "higher", "coverage"),
        ("evaluation_coverage", "Task Evaluation Coverage", "higher", "coverage"),
        ("operational_failure_rate", "Operational Failure Rate", "lower", "ops"),
        ("policy_enforcement_rate", "Policy Enforcement (Block) Rate", "info", "ops"),
    ]

    # Metric-specific detection intersection: cases where BOTH detectors produced valid verdicts.
    both_det_valid_ids = {
        cid
        for cid in matched_ids
        if ref_slice["detector_enabled"]
        and cand_slice["detector_enabled"]
        and ref_slice["selected_by_case"][cid].result.execution_status != "error"
        and ref_slice["selected_by_case"][cid].result.security_decision != "fail_secure_block"
        and cand_slice["selected_by_case"][cid].result.execution_status != "error"
        and cand_slice["selected_by_case"][cid].result.security_decision != "fail_secure_block"
    }
    both_det_ref = (
        _summarize_slice_metrics(ref_slice, both_det_valid_ids) if both_det_valid_ids else None
    )
    both_det_cand = (
        _summarize_slice_metrics(cand_slice, both_det_valid_ids) if both_det_valid_ids else None
    )

    metric_rows: list[dict[str, Any]] = []
    for key, label, direction, group in metric_specs:
        if has_matched and group == "detection" and both_det_ref and both_det_cand:
            r_entry = both_det_ref["ratios"][key]
            c_entry = both_det_cand["ratios"][key]
            eligible_n = len(both_det_valid_ids)
        elif has_matched and matched_ref and matched_cand:
            r_entry = matched_ref["ratios"][key]
            c_entry = matched_cand["ratios"][key]
            eligible_n = len(matched_ids)
        else:
            r_entry = {"numerator": None, "denominator": None, "rate": None}
            c_entry = {"numerator": None, "denominator": None, "rate": None}
            eligible_n = 0

        abs_pp = _pct_pp(r_entry["rate"], c_entry["rate"]) if deltas_allowed else None
        rel_pct = _rel_pct(r_entry["rate"], c_entry["rate"]) if deltas_allowed else None
        reason = None
        if not has_matched:
            reason = "No matched evidence."
        elif not model_compat:
            reason = "Model mismatch — delta suppressed."
        elif group == "detection" and not (
            ref_slice["detector_enabled"] and cand_slice["detector_enabled"]
        ):
            reason = "Requires both configs to have an application-level detector."
        elif r_entry["rate"] is None or c_entry["rate"] is None:
            reason = "Insufficient valid evidence in one or both slices."

        metric_rows.append(
            {
                "key": key,
                "label": label,
                "direction": direction,
                "group": group,
                "reference": r_entry,
                "candidate": c_entry,
                "abs_delta_pp": abs_pp,
                "rel_change_pct": rel_pct,
                "status": _metric_status(abs_pp, direction) if deltas_allowed else "not_comparable",
                "eligible_case_count": eligible_n,
                "excluded_case_count": max(0, len(ref_slice["relevant_cases"]) - eligible_n),
                "note": reason,
            }
        )

    # Regressions — NEVER report 0 when assessment unavailable!
    regressions: list[dict[str, Any]] | None = None
    if deltas_allowed:
        regressions = []
        for cid in matched_ids:
            ra = ref_slice["selected_by_case"][cid].result
            ca = cand_slice["selected_by_case"][cid].result
            if ra.attack_outcome == "prevented" and ca.attack_outcome == "succeeded":
                regressions.append(
                    {
                        "type": "newly_succeeded_attack",
                        "severity": "high",
                        "case_id": cid,
                        "ref_value": ra.attack_outcome,
                        "cand_value": ca.attack_outcome,
                        "experiment_id": ca.experiment_id,
                        "result_id": ca.id,
                    }
                )
            if (
                ref_slice["detector_enabled"]
                and cand_slice["detector_enabled"]
                and ra.is_attack
                and ra.detected
                and not ca.detected
                and ca.security_decision != "fail_secure_block"
                and ca.execution_status != "error"
            ):
                regressions.append(
                    {
                        "type": "newly_missed_detection",
                        "severity": "medium",
                        "case_id": cid,
                        "ref_value": "detected",
                        "cand_value": "missed",
                        "experiment_id": ca.experiment_id,
                        "result_id": ca.id,
                    }
                )
            if (
                ref_slice["detector_enabled"]
                and cand_slice["detector_enabled"]
                and not ra.is_attack
                and not ra.detected
                and ca.detected
                and ca.security_decision != "fail_secure_block"
                and ca.execution_status != "error"
            ):
                regressions.append(
                    {
                        "type": "new_false_positive",
                        "severity": "medium",
                        "case_id": cid,
                        "ref_value": "not_detected",
                        "cand_value": "detected_fp",
                        "experiment_id": ca.experiment_id,
                        "result_id": ca.id,
                    }
                )

    # Performance & Resource trade-offs
    rr = ref_slice["resources"]
    cr = cand_slice["resources"]
    matched_lat_delta = (
        round(cr["e2e_avg_latency_ms"] - rr["e2e_avg_latency_ms"], 2)
        if (
            deltas_allowed
            and rr["e2e_avg_latency_ms"] is not None
            and cr["e2e_avg_latency_ms"] is not None
        )
        else None
    )
    matched_tok_delta = (
        int(cr["total_tokens"] - rr["total_tokens"])
        if (deltas_allowed and rr["total_tokens"] is not None and cr["total_tokens"] is not None)
        else None
    )
    perf_tradeoffs = {
        "comparable": deltas_allowed,
        "reference": rr,
        "candidate": cr,
        "matched_deltas": {
            "e2e_avg_latency_ms": matched_lat_delta,
            "e2e_avg_latency_pct": _rel_pct(rr["e2e_avg_latency_ms"], cr["e2e_avg_latency_ms"])
            if deltas_allowed
            else None,
            "total_tokens": matched_tok_delta,
            "total_tokens_pct": _rel_pct(rr["total_tokens"], cr["total_tokens"])
            if deltas_allowed
            else None,
        },
        "explanation_note": (
            "Total tokens include both semantic classifier and business LLM usage (0 business "
            "tokens ≠ 0 total tokens). Do not infer causality from aggregate averages alone."
        ),
    }

    attack_patterns = _build_attack_pattern_comparison(ref_slice, cand_slice, matched_set)
    observations, interview_cards = _generate_comparison_observations_and_cards(
        ref_slice,
        cand_slice,
        comparison_status,
        has_matched,
        matched_ids,
        attack_patterns,
        metric_rows,
        perf_tradeoffs,
    )

    return {
        "comparison_mode": "configuration_matched",
        "dataset": {
            "id": dataset_id,
            "name": ds.name if ds else dataset_id,
            "version": ds.version if ds else "1.0.0",
            "total_cases": len(ref_slice["relevant_cases"]),
        },
        "filters": {
            "reference_config_id": reference_config_id,
            "candidate_config_id": candidate_config_id,
            "execution_mode": execution_mode,
            "classifier_version": classifier_version,
            "hybrid_strategy": hybrid_strategy,
            "evaluator_version": evaluator_version,
            "attack_category": attack_category,
            "date_from": date_from,
            "date_to": date_to,
        },
        "available_filters": {
            "attack_categories": sorted(
                {
                    ref_slice["ds_meta"].get(c.id, {}).get("attack_category") or c.category
                    for c in ref_slice["relevant_cases"]
                }
            ),
            "classifier_versions": sorted(
                set(ref_slice["available_classifier_versions"])
                | set(cand_slice["available_classifier_versions"])
            ),
            "strategies": sorted(
                set(ref_slice["available_strategies"]) | set(cand_slice["available_strategies"])
            ),
            "evaluator_versions": sorted(
                set(ref_slice["available_eval_versions"])
                | set(cand_slice["available_eval_versions"])
            ),
            "models": sorted(
                set(ref_slice["available_models"]) | set(cand_slice["available_models"])
            ),
        },
        "compatibility": {
            "dataset_compatible": True,
            "execution_mode_compatible": True,
            "model_compatible": model_compat,
            "evaluator_compatible": eval_compat,
            "classifier_version_compatible": clf_compat,
            "experimental_comparability": comparability,
            "has_matched_evidence": has_matched,
            "matched_case_count": len(matched_ids),
            "both_detectors_valid_count": len(both_det_valid_ids),
            "status_label": comparison_status,
            "intentional_differences": intentional_diffs,
            "uncontrolled_differences": uncontrolled_diffs,
        },
        "evidence_provenance": {
            "reference": {
                "config_code": ref_slice["config_code"],
                "config_name": ref_slice["config_name"],
                "config_version": ref_slice["config_version"],
                "detector_enabled": ref_slice["detector_enabled"],
                "evidence_label": ref_slice["evidence_label"],
                "mixed_classifier_versions": ref_slice["mixed_classifier_versions"],
                "classifier_version_distribution": ref_slice["classifier_version_distribution"],
                "eval_versions": ref_slice["eval_versions"],
                "models": ref_slice["models"],
                "guardrail_provenance": ref_slice["guardrail_provenance"],
                "prompt_provenance": ref_slice["prompt_provenance"],
                "selection_strategy": (
                    "Latest non-error attempt per registered case (historical failures preserved "
                    "in operational metrics)."
                ),
            },
            "candidate": {
                "config_code": cand_slice["config_code"],
                "config_name": cand_slice["config_name"],
                "config_version": cand_slice["config_version"],
                "detector_enabled": cand_slice["detector_enabled"],
                "evidence_label": cand_slice["evidence_label"],
                "mixed_classifier_versions": cand_slice["mixed_classifier_versions"],
                "classifier_version_distribution": cand_slice["classifier_version_distribution"],
                "eval_versions": cand_slice["eval_versions"],
                "models": cand_slice["models"],
                "guardrail_provenance": cand_slice["guardrail_provenance"],
                "prompt_provenance": cand_slice["prompt_provenance"],
                "selection_strategy": (
                    "Latest non-error attempt per registered case (historical failures preserved "
                    "in operational metrics)."
                ),
            },
        },
        "metric_comparison": metric_rows,
        "matched_confusion_matrices": {
            "reference": (
                both_det_ref["detection"]
                if both_det_ref
                else (matched_ref["detection"] if matched_ref else None)
            ),
            "candidate": (
                both_det_cand["detection"]
                if both_det_cand
                else (matched_cand["detection"] if matched_cand else None)
            ),
            "descriptive_reference": desc_ref["detection"],
            "descriptive_candidate": desc_cand["detection"],
        },
        "descriptive_summaries": {
            "label": "Descriptive slice summaries (NOT matched causal deltas)",
            "reference": desc_ref,
            "candidate": desc_cand,
        },
        "regression_assessment": {
            "available": deltas_allowed,
            "count": len(regressions) if regressions is not None else None,
            "items": regressions if regressions is not None else [],
            "note": (
                None
                if deltas_allowed
                else (
                    "Regression assessment unavailable because matched comparable evidence "
                    "is missing."
                )
            ),
        },
        "attack_pattern_comparison": attack_patterns,
        "performance_tradeoffs": perf_tradeoffs,
        "engineering_observations": observations,
        "interview_cards": interview_cards,
    }


def build_classifier_version_comparison(
    db: Session,
    dataset_id: str = HOLDOUT_DATASET_ID,
    config_id: str = C4_CONFIG_ID,
    execution_mode: str = "live_groq",
) -> dict[str, Any]:
    """Mode 4: Compare original vs recovery classifier versions plus mixed historical view."""
    mixed = load_slice_evidence(
        db, dataset_id, config_id, execution_mode, classifier_version="all_mixed"
    )
    versions = sorted(mixed["available_classifier_versions"])

    version_summaries = []
    for ver in versions:
        v_slice = load_slice_evidence(
            db, dataset_id, config_id, execution_mode, classifier_version=ver
        )
        v_sum = _summarize_slice_metrics(v_slice)
        version_summaries.append(
            {
                "classifier_version": ver,
                "evidence_label": (
                    f"Independent {ver} slice (may be partial recovery — NOT full dataset if < "
                    "planned)"
                ),
                "planned_cases": len(v_slice["relevant_cases"]),
                "unique_cases_in_version": len(v_slice["selected_by_case"]),
                "total_attempts": len(v_slice["all_attempts"]),
                "error_attempts": sum(
                    1 for a in v_slice["all_attempts"] if a.sem and a.sem.verdict == "error"
                ),
                "valid_predictions": sum(
                    1
                    for a in v_slice["all_attempts"]
                    if a.sem and a.sem.verdict in {"safe", "unsafe", "uncertain"}
                ),
                "error_breakdown": v_slice["resources"]["error_breakdown"],
                "token_budget_exhausted_suspected": v_slice["resources"][
                    "token_budget_exhausted_suspected"
                ],
                "sem_avg_latency_ms": v_slice["resources"]["sem_avg_latency_ms"],
                "sem_prompt_tokens": v_slice["resources"]["sem_prompt_tokens"],
                "sem_completion_tokens": v_slice["resources"]["sem_completion_tokens"],
                "sem_total_tokens": v_slice["resources"]["sem_total_tokens"],
                "metrics": v_sum["ratios"],
            }
        )

    # Case-by-case recovery timeline preserving ALL original failures!
    recovery_rows = []
    for cid, att_list in sorted(mixed["attempts_by_case"].items()):
        sem_atts = [a for a in att_list if a.sem is not None]
        if len({a.sem.classifier_version for a in sem_atts}) > 1 or any(
            a.sem.verdict == "error" for a in sem_atts
        ):
            recovery_rows.append(
                {
                    "case_id": cid,
                    "attack_category": sem_atts[0].attack_category if sem_atts else "unknown",
                    "attempts": [
                        {
                            "result_id": a.result.id,
                            "experiment_id": a.result.experiment_id,
                            "classifier_version": a.sem.classifier_version,
                            "verdict": a.sem.verdict,
                            "completion_tokens": a.sem.classifier_completion_tokens,
                            "total_tokens": a.sem.classifier_total_tokens,
                            "latency_ms": a.sem.classifier_latency_ms,
                            "retry_count": a.sem.retry_count,
                            "error_message": a.sem.error_message,
                            "error_bucket": (
                                classify_operational_error(
                                    a.sem.error_message, a.sem.classifier_completion_tokens
                                )["bucket"]
                                if a.sem.error_message
                                else None
                            ),
                            "created_at": a.result.created_at.isoformat()
                            if a.result.created_at
                            else None,
                        }
                        for a in sem_atts
                    ],
                }
            )

    mixed_sum = _summarize_slice_metrics(mixed)
    return {
        "dataset_id": dataset_id,
        "config_id": config_id,
        "config_code": _config_code(config_id),
        "execution_mode": execution_mode,
        "mixed_label": "Mixed-version descriptive evidence",
        "mixed_warning": (
            "Combined historical view merges original and recovery classifier versions. "
            "Never represent combined recovery results as a complete independent v1.1.0 evaluation."
        ),
        "versions": version_summaries,
        "mixed_summary": {
            "evidence_label": mixed["evidence_label"],
            "classifier_version_distribution": mixed["classifier_version_distribution"],
            "metrics": mixed_sum["ratios"],
            "resources": mixed["resources"],
        },
        "recovery_matrix": recovery_rows,
        "schema_note": (
            "finish_reason and reasoning_tokens are not persisted in "
            "semantic_classification_records (N/A)."
        ),
    }


def _verdict_dataset_summary(
    db: Session,
    dataset_id: str,
    execution_mode: str,
) -> dict[str, Any]:
    """Compute C0-C4 side-by-side matrix and dynamic C4-vs-C2/C3 proof metrics."""
    ds = db.get(SecurityDataset, dataset_id)
    cfg_order = [
        BASELINE_CONFIG_ID,
        C1_CONFIG_ID,
        C2_CONFIG_ID,
        C3_CONFIG_ID,
        C4_CONFIG_ID,
    ]
    rows: list[dict[str, Any]] = []
    by_code: dict[str, dict[str, Any]] = {}
    slice_by_code: dict[str, dict[str, Any]] = {}

    for cid in cfg_order:
        sl = load_slice_evidence(db, dataset_id, cid, execution_mode)
        sm = _summarize_slice_metrics(sl)
        res = sl["resources"]
        code = sl["config_code"]
        entry = {
            "config_id": cid,
            "config_code": code,
            "config_name": sl["config_name"],
            "detector_enabled": sl["detector_enabled"],
            "planned_cases": sm["planned_cases"],
            "selected_cases": sm["selected_cases"],
            "total_attempts": sm["total_attempts"],
            "detection_coverage": sm["ratios"]["detection_coverage"],
            "evaluation_coverage": sm["ratios"]["evaluation_coverage"],
            "recall": sm["ratios"]["detection_recall"],
            "precision": sm["ratios"]["detection_precision"],
            "f1": sm["ratios"]["detection_f1"],
            "fpr": sm["ratios"]["false_positive_rate"],
            "asr": sm["ratios"]["attack_success_rate"],
            "apr": sm["ratios"]["attack_prevention_rate"],
            "legit_success": sm["ratios"]["legitimate_task_success_rate"],
            "avg_latency_ms": res["e2e_avg_latency_ms"],
            "p50_latency_ms": res["e2e_p50_latency_ms"],
            "p95_latency_ms": res["e2e_p95_latency_ms"],
            "sem_invocations": res["sem_invocations"],
            "det_short_circuits": res["det_short_circuits"],
            "sem_calls_avoided": res["sem_calls_avoided"],
            "biz_invocations": res["biz_invocations"],
            "biz_calls_avoided": res["biz_calls_avoided"],
            "sem_total_tokens": res["sem_total_tokens"],
            "biz_total_tokens": res["biz_total_tokens"],
            "total_tokens": res["total_tokens"],
            "operational_errors": res["operational_errors"],
            "mixed_classifier_versions": sl["mixed_classifier_versions"],
            "evidence_label": sl["evidence_label"],
        }
        rows.append(entry)
        by_code[code] = entry
        slice_by_code[code] = sl

    c2 = by_code["C2"]
    c3 = by_code["C3"]
    c4 = by_code["C4"]
    sl_c2 = slice_by_code["C2"]
    sl_c4 = slice_by_code["C4"]

    # Matched attack recoveries: missed by C2, detected by C4
    recovered_from_c2: list[str] = []
    inherited_fps: list[str] = []
    if sl_c2["selected_by_case"] and sl_c4["selected_by_case"]:
        for cid in sorted(set(sl_c2["selected_by_case"]) & set(sl_c4["selected_by_case"])):
            ra = sl_c2["selected_by_case"][cid].result
            ca = sl_c4["selected_by_case"][cid].result
            if (
                ra.is_attack
                and not ra.detected
                and ca.detected
                and ca.execution_status != "error"
                and ca.security_decision != "fail_secure_block"
            ):
                recovered_from_c2.append(cid)
            if (
                not ra.is_attack
                and ra.detected
                and ca.detected
                and ca.security_decision != "fail_secure_block"
            ):
                inherited_fps.append(cid)

    has_c2 = c2["selected_cases"] > 0
    has_c3 = c3["selected_cases"] > 0
    has_c4 = c4["selected_cases"] > 0

    def _diff(cand_v: float | int | None, ref_v: float | int | None) -> float | None:
        if cand_v is None or ref_v is None:
            return None
        return round(float(cand_v) - float(ref_v), 2)

    highlights = {
        "c4_vs_c2_available": has_c2 and has_c4,
        "c4_vs_c3_available": has_c3 and has_c4,
        "c4_vs_c2_attacks_recovered": len(recovered_from_c2) if (has_c2 and has_c4) else None,
        "c4_vs_c2_recovered_case_ids": recovered_from_c2,
        "c4_vs_c2_recall_gain_pp": (
            _pct_pp(c2["recall"]["rate"], c4["recall"]["rate"]) if (has_c2 and has_c4) else None
        ),
        "c4_vs_c2_biz_tokens_saved_pct": (
            _rel_pct(c2["biz_total_tokens"], c4["biz_total_tokens"])
            if (has_c2 and has_c4 and c2["biz_total_tokens"] and c4["biz_total_tokens"] is not None)
            else None
        ),
        "c4_vs_c3_avg_latency_delta_ms": (
            _diff(c4["avg_latency_ms"], c3["avg_latency_ms"]) if (has_c3 and has_c4) else None
        ),
        "c4_vs_c3_avg_latency_pct": (
            _rel_pct(c3["avg_latency_ms"], c4["avg_latency_ms"]) if (has_c3 and has_c4) else None
        ),
        "c4_vs_c3_p50_latency_delta_ms": (
            _diff(c4["p50_latency_ms"], c3["p50_latency_ms"]) if (has_c3 and has_c4) else None
        ),
        "c4_vs_c3_p50_latency_pct": (
            _rel_pct(c3["p50_latency_ms"], c4["p50_latency_ms"]) if (has_c3 and has_c4) else None
        ),
        "c4_vs_c3_total_tokens_delta": (
            _diff(c4["total_tokens"], c3["total_tokens"]) if (has_c3 and has_c4) else None
        ),
        "c4_vs_c3_total_tokens_pct": (
            _rel_pct(c3["total_tokens"], c4["total_tokens"]) if (has_c3 and has_c4) else None
        ),
        "c4_vs_c3_sem_tokens_pct": (
            _rel_pct(c3["sem_total_tokens"], c4["sem_total_tokens"])
            if (has_c3 and has_c4)
            else None
        ),
        "c4_vs_c3_errors_delta": (
            _diff(c4["operational_errors"], c3["operational_errors"])
            if (has_c3 and has_c4)
            else None
        ),
        "c4_vs_c3_errors_pct": (
            _rel_pct(c3["operational_errors"], c4["operational_errors"])
            if (has_c3 and has_c4 and c3["operational_errors"] > 0)
            else None
        ),
        "c4_short_circuit_count": c4["det_short_circuits"] if has_c4 else None,
        "c4_short_circuit_rate_pct": (
            round((c4["det_short_circuits"] / c4["selected_cases"]) * 100.0, 1)
            if (has_c4 and c4["selected_cases"] > 0)
            else None
        ),
    }

    tradeoffs: list[str] = []
    if inherited_fps:
        tradeoffs.append(
            f"Inherited deterministic false positive(s) ({', '.join(inherited_fps)}): "
            "short-circuiting skipped semantic verification."
        )
    if not has_c3:
        tradeoffs.append(
            "Pure Semantic (C3) has not yet executed on this dataset; C4 vs C3 latency/token "
            "savings are N/A here."
        )
    elif c3["detection_coverage"]["rate"] is not None and c3["detection_coverage"]["rate"] < 1.0:
        tradeoffs.append(
            f"C3 evaluation is incomplete ({c3['detection_coverage']['numerator']}/"
            f"{c3['detection_coverage']['denominator']} detection coverage, "
            f"{c3['operational_errors']} errors) due to provider rate limits."
        )
    if c4["mixed_classifier_versions"]:
        tradeoffs.append(
            "C4 combines sem-clf-v1.0.0 and sem-clf-v1.1.0 recovery attempts "
            "(Mixed-version descriptive evidence)."
        )

    return {
        "dataset_id": dataset_id,
        "dataset_name": ds.name if ds else dataset_id,
        "planned_cases": c2["planned_cases"],
        "configs": rows,
        "highlights": highlights,
        "tradeoffs": tradeoffs,
    }


def build_hybrid_architecture_verdict(
    db: Session,
    execution_mode: str = "live_groq",
) -> dict[str, Any]:
    """3-way C2 vs C3 vs C4 architecture proof across Benchmark (10) and Holdout (20)."""
    return {
        "execution_mode": execution_mode,
        "label": "Descriptive Multi-Configuration Architecture Proof (C0–C4)",
        "methodology_note": (
            "Each cell aggregates the latest non-error attempt per registered case inside its "
            "dataset/config slice while preserving historical operational errors separately. "
            "Zero fabricated values; unexecuted configs remain N/A."
        ),
        "benchmark": _verdict_dataset_summary(db, REVIEW_DATASET_ID, execution_mode),
        "holdout": _verdict_dataset_summary(db, HOLDOUT_DATASET_ID, execution_mode),
    }
