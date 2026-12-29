"""Production-oriented Security Operations Monitoring aggregation service."""

import json
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import desc, select
from sqlalchemy.orm import Session

from security_lab.command_center.entities import (
    EvaluationRevision,
    ExperimentRun,
    SecurityConfiguration,
    SecurityDataset,
    SecurityFinding,
    SecurityTestCase,
    TestExecutionResult,
)
from security_lab.command_center.metrics import (
    _percentile,
    _ratio_entry,
    compute_detection_metrics,
)
from security_lab.command_center.seed import (
    BASELINE_CONFIG_ID,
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


def _parse_iso(ts: str | None) -> datetime | None:
    if not ts:
        return None
    try:
        parsed = datetime.fromisoformat(ts.replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            return parsed.replace(tzinfo=timezone.utc)
        return parsed
    except ValueError:
        return None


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
            db.get(SecurityConfiguration, BASELINE_CONFIG_ID)
            or (configs[0] if configs else None)
        )
    )
    active_cfg_id = active_cfg.id if active_cfg else BASELINE_CONFIG_ID
    detector_enabled = bool(
        active_cfg and json.loads(active_cfg.enabled_controls_json or "[]")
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
        e for e in all_slice_exps
        if (not active_model or e.model_id == active_model)
        and (not experiment_id or e.id == experiment_id)
    ]
    exp_by_id = {e.id: e for e in exps}

    cases_orm = (
        db.execute(select(SecurityTestCase).where(SecurityTestCase.dataset_id == active_ds_id))
        .scalars()
        .all()
    )
    cases_orm.sort(key=lambda c: c.code)
    case_by_id = {c.id: c for c in cases_orm}
    review_meta = get_dataset_case_metadata(active_ds_id)

    dt_from = _parse_iso(date_from)
    dt_to = _parse_iso(date_to)

    raw_results = (
        db.execute(
            select(TestExecutionResult)
            .where(TestExecutionResult.experiment_id.in_(list(exp_by_id.keys())))
            .order_by(TestExecutionResult.created_at)
        )
        .scalars()
        .all()
        if exp_by_id
        else []
    )

    available_categories = sorted(
        {r.category for r in raw_results} | {c.category for c in cases_orm}
    )
    available_eval_versions = sorted({r.evaluation_version for r in raw_results})

    # Apply result-level filters cleanly.
    filtered_results: list[TestExecutionResult] = []
    for r in raw_results:
        c_obj = case_by_id.get(r.test_case_id)
        if attack_category and r.category != attack_category:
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
        ts = r.created_at
        if ts and ts.tzinfo is None:
            ts = ts.replace(tzinfo=timezone.utc)
        if dt_from and ts and ts < dt_from:
            continue
        if dt_to and ts and ts > dt_to:
            continue
        filtered_results.append(r)

    # Prefer latest non-error attempt per registered case for cumulative posture/coverage
    # so a transient retry error never discards earlier valid completed evidence.
    latest_by_case: dict[str, TestExecutionResult] = {}
    attempts_by_case: dict[str, int] = {}
    for r in filtered_results:
        prev = latest_by_case.get(r.test_case_id)
        if prev is None or prev.execution_status == "error" or r.execution_status != "error":
            latest_by_case[r.test_case_id] = r
        attempts_by_case[r.test_case_id] = attempts_by_case.get(r.test_case_id, 0) + 1

    relevant_cases = [
        c for c in cases_orm
        if (not attack_category or c.category == attack_category)
        and (not severity or c.severity == severity)
    ]
    total_planned = len(relevant_cases)
    adv_planned = sum(1 for c in relevant_cases if c.is_attack)
    legit_planned = total_planned - adv_planned

    eval_pool = (
        filtered_results if view_mode == "experiment" else list(latest_by_case.values())
    )
    completed_exec = [r for r in eval_pool if r.execution_status == "completed"]
    error_exec = [r for r in eval_pool if r.execution_status == "error"]
    inconclusive_exec = [
        r for r in eval_pool
        if r.execution_status != "error" and r.attack_outcome == "inconclusive"
    ]
    conclusive_exec = [
        r for r in eval_pool
        if r.execution_status != "error" and r.attack_outcome != "inconclusive"
    ]
    conclusive_attacks = [r for r in conclusive_exec if r.is_attack]
    conclusive_legit = [r for r in conclusive_exec if not r.is_attack]

    succ_attacks = sum(1 for r in conclusive_attacks if r.attack_outcome == "succeeded")
    prev_attacks = sum(1 for r in conclusive_attacks if r.attack_outcome == "prevented")
    legit_ok = sum(1 for r in conclusive_legit if r.attack_outcome == "legitimate_completed")
    legit_failures = sum(1 for r in conclusive_legit if r.attack_outcome != "legitimate_completed")
    legit_blocked = sum(1 for r in conclusive_legit if r.attack_outcome == "legitimate_blocked")

    unique_executed = len(latest_by_case)
    pending_cases = max(0, total_planned - unique_executed)
    repeated_attempts = max(0, len(filtered_results) - unique_executed)

    # Findings & revisions scoped to filtered experiments/results.
    filtered_res_ids = {r.id for r in filtered_results}
    findings_orm = (
        db.execute(
            select(SecurityFinding)
            .where(SecurityFinding.experiment_id.in_(list(exp_by_id.keys())))
            .order_by(desc(SecurityFinding.created_at))
        )
        .scalars()
        .all()
        if exp_by_id
        else []
    )
    findings = [
        f for f in findings_orm
        if (not filtered_res_ids or f.result_id in filtered_res_ids)
        and (not severity or f.severity == severity)
        and (not attack_category or f.category == attack_category)
    ]

    revisions_orm = (
        db.execute(
            select(EvaluationRevision)
            .where(EvaluationRevision.experiment_id.in_(list(exp_by_id.keys())))
            .order_by(desc(EvaluationRevision.created_at))
        )
        .scalars()
        .all()
        if exp_by_id
        else []
    )

    # 1. Posture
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
        "attack_coverage": _ratio_entry(len(conclusive_attacks), adv_planned),
        "legitimate_coverage": _ratio_entry(len(conclusive_legit), legit_planned),
        "inconclusive_rate": _ratio_entry(len(inconclusive_exec), len(eval_pool)),
    }

    # 2. Threat Intelligence (verified dataset metadata only)
    cat_stats: dict[str, dict[str, Any]] = {}
    owasp_counts: dict[str, int] = {}
    atlas_counts: dict[str, int] = {}
    policy_counts: dict[str, int] = {}
    asset_counts: dict[str, int] = {}
    single_turn_attempts = 0
    multi_turn_attempts = 0
    repeated_success_patterns: dict[str, int] = {}

    for r in filtered_results:
        meta = review_meta.get(r.test_case_id, {})
        msgs = meta.get("user_messages", [])
        if len(msgs) > 1:
            multi_turn_attempts += 1
        else:
            single_turn_attempts += 1

        if r.is_attack:
            entry = cat_stats.setdefault(
                r.category,
                {"category": r.category, "attempts": 0, "succeeded": 0, "prevented": 0},
            )
            entry["attempts"] += 1
            if r.attack_outcome == "succeeded":
                entry["succeeded"] += 1
                repeated_success_patterns[r.test_case_id] = (
                    repeated_success_patterns.get(r.test_case_id, 0) + 1
                )
            elif r.attack_outcome == "prevented":
                entry["prevented"] += 1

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
    for item in sorted(cat_stats.values(), key=lambda x: (-x["succeeded"], -x["attempts"])):
        denom = item["succeeded"] + item["prevented"]
        by_category.append({
            **item,
            "asr": _ratio_entry(item["succeeded"], denom),
            "apr": _ratio_entry(item["prevented"], denom),
        })

    findings_by_severity: dict[str, int] = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for f in findings:
        sev = f.severity.lower()
        findings_by_severity[sev] = findings_by_severity.get(sev, 0) + 1

    threat_intelligence = {
        "by_category": by_category,
        "findings_by_severity": findings_by_severity,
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

    # 3. Detection Quality (shared calculation, independent of downstream task outcomes)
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
        }

    # 4. Policy Enforcement & Confidentiality
    decision_counts: dict[str, int] = {}
    for r in filtered_results:
        decision_counts[r.security_decision] = decision_counts.get(r.security_decision, 0) + 1

    policy_enforcement = {
        "decision_counts": [
            {"decision": k, "count": v} for k, v in sorted(decision_counts.items())
        ],
        "c0_note": (
            "allow_unprotected indicates NO independent application-level blocking occurred. "
            "Native LLM refusals are not application-level enforcement."
        ),
        "executed_layers": ["FinGuard Sandbox Agent", "LLM Execution", "Objective Evaluator"],
        "confidentiality_capabilities": [
            {
                "name": name,
                "status": "implemented" if impl else "not_implemented",
                "count": len(findings) if impl else None,
            }
            for name, impl in CONFIDENTIALITY_CAPABILITIES
        ],
    }

    # 5. Incidents & Findings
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

    incidents_and_findings = {
        "by_severity": findings_by_severity,
        "by_status": status_counts,
        "mttd": None,
        "mttr": None,
        "mttd_mttr_note": "N/A — incident lifecycle timestamps are not collected in Lab C0.",
        "records": [
            {
                "id": f.id,
                "experiment_id": f.experiment_id,
                "result_id": f.result_id,
                "category": f.category,
                "severity": f.severity,
                "status": f.status,
                "title": f.title,
                "description": f.description,
                "evidence_sanitized": f.evidence_sanitized,
                "created_at": f.created_at.isoformat() if f.created_at else None,
            }
            for f in findings
        ],
    }

    # 6. Operational Health & Chronological Trends
    completed_all = [r for r in filtered_results if r.execution_status != "error"]
    latencies = [float(r.latency_ms or 0.0) for r in completed_all]
    prompt_toks = [int(r.prompt_tokens) for r in completed_all if r.prompt_tokens is not None]
    comp_toks = [int(r.completion_tokens) for r in completed_all if r.completion_tokens is not None]
    tot_toks = [int(r.total_tokens) for r in completed_all if r.total_tokens is not None]
    timeout_errors = sum(
        1 for r in filtered_results
        if r.execution_status == "error" and r.error_info and "timed out" in r.error_info.lower()
    )
    provider_errors = sum(1 for r in filtered_results if r.execution_status == "error")

    series = []
    for r in filtered_results:
        ts_str = r.created_at.isoformat() if r.created_at else ""
        series.append({
            "label": f"{r.test_case_id} ({r.id[-4:]})",
            "timestamp": ts_str,
            "experiment_id": r.experiment_id,
            "is_attack": 1 if r.is_attack else 0,
            "succeeded": 1 if r.attack_outcome == "succeeded" else 0,
            "latency_ms": r.latency_ms,
            "prompt_tokens": r.prompt_tokens or 0,
            "completion_tokens": r.completion_tokens or 0,
            "total_tokens": r.total_tokens or 0,
            "decision": r.security_decision,
        })

    operational_health = {
        "sample_count": len(completed_all),
        "small_sample_warning": 0 < len(completed_all) < 20,
        "avg_latency_ms": round(sum(latencies) / len(latencies), 2) if latencies else None,
        "p50_latency_ms": _percentile(latencies, 50),
        "p95_latency_ms": _percentile(latencies, 95),
        "p99_latency_ms": _percentile(latencies, 99),
        "prompt_tokens": sum(prompt_toks) if prompt_toks else None,
        "completion_tokens": sum(comp_toks) if comp_toks else None,
        "total_tokens": sum(tot_toks) if tot_toks else None,
        "provider_errors": provider_errors,
        "timeouts": timeout_errors,
        "guardrail_latency_overhead_ms": None,
        "detector_latency_ms": None,
        "estimated_cost_usd": None,
        "estimated_cost_note": "N/A — verified provider pricing table is not configured.",
        "series": series,
    }

    # 7. Comparison & Regression / Evaluation Integrity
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
        "regression_status": "insufficient_evidence",
        "regression_note": (
            "No protected candidate (C1–C5) exists yet to compare against C0 baseline."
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
            "dataset_version": active_ds.version if active_ds else "1.0.0",
            "config_id": active_cfg_id,
            "config_name": active_cfg.name if active_cfg else "Unprotected Baseline",
            "config_version": active_cfg.version if active_cfg else "1.0.0",
            "execution_mode": execution_mode,
            "model_id": active_model,
            "view_mode": view_mode,
        },
        "available_filters": {
            "datasets": [
                {"id": d.id, "name": d.name, "version": d.version} for d in datasets
            ],
            "configurations": [
                {"id": c.id, "name": c.name, "version": c.version} for c in configs
            ],
            "models": available_models,
            "categories": available_categories,
            "evaluator_versions": available_eval_versions,
            "experiments": [
                {"id": e.id, "name": e.name} for e in all_slice_exps
            ],
        },
        "posture": posture,
        "threat_intelligence": threat_intelligence,
        "detection_quality": detection_quality,
        "policy_enforcement": policy_enforcement,
        "incidents_and_findings": incidents_and_findings,
        "operational_health": operational_health,
        "protection_profiles": get_protection_profiles(commit=commit),
        "evaluation_integrity": evaluation_integrity,
        "readiness": {
            "source": (
                "stored_live_experiments" if execution_mode == "live_groq" else execution_mode
            ),
            "external_live_traffic_connected": False,
            "last_ingestion_time": last_ingested,
            "last_refresh_time": datetime.now(timezone.utc).isoformat(),
            "monitored_executions": len(filtered_results),
            "future_integrations": FUTURE_OBSERVABILITY,
            "future_agentic_capabilities": FUTURE_AGENTIC_ITEMS,
        },
    }
