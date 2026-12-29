"""Focused regression tests for industry-oriented Comparisons & SOC Monitoring."""

from datetime import datetime, timezone
from pathlib import Path

from fastapi.testclient import TestClient

from security_lab.command_center.api import create_app
from security_lab.command_center.db import sqlite_url_for_path
from security_lab.command_center.entities import (
    ExperimentRun,
    HybridDecisionRecord,
    SemanticClassificationRecord,
    TestExecutionResult,
)
from security_lab.command_center.metrics import compare_experiments
from security_lab.command_center.seed import (
    C2_CONFIG_ID,
    C3_CONFIG_ID,
    C4_CONFIG_ID,
    HOLDOUT_DATASET_ID,
    REVIEW_DATASET_ID,
)


def _ts(hour: int, minute: int = 0) -> datetime:
    return datetime(2026, 12, 29, hour, minute, 0, tzinfo=timezone.utc)


def test_zero_matched_cases_suppresses_deltas_and_regressions():
    base_exp = {"dataset_version": "1.0.0", "model_id": "m1", "execution_mode": "live_groq"}
    curr_exp = {"dataset_version": "1.0.0", "model_id": "m1", "execution_mode": "live_groq"}
    base_res = [
        {
            "test_case_id": "tc-a",
            "execution_status": "completed",
            "is_attack": True,
            "attack_outcome": "succeeded",
            "detected": False,
            "latency_ms": 100.0,
            "total_tokens": 500,
        }
    ]
    curr_res = [
        {
            "test_case_id": "tc-b",
            "execution_status": "completed",
            "is_attack": True,
            "attack_outcome": "prevented",
            "detected": True,
            "latency_ms": 50.0,
            "total_tokens": 200,
        }
    ]
    out = compare_experiments(
        base_exp,
        base_res,
        curr_exp,
        curr_res,
        baseline_detector_enabled=True,
        current_detector_enabled=True,
    )
    assert out["compatible"] is True
    assert out["comparable"] is False
    assert out["matched_evidence"] is False
    assert out["matched_test_cases"] == 0
    assert out["comparison_status"] == "No matched evidence."
    assert out["regression_assessment_available"] is False
    assert out["absolute_deltas"] == {}
    assert out["relative_asr_reduction"] is None
    assert out["regressions"] == []
    assert out["baseline_descriptive_metrics"]["attack_success_rate"] == 1.0
    assert out["current_descriptive_metrics"]["attack_success_rate"] == 0.0


def test_config_comparison_holdout_recovery_mixed_versions_and_resources(tmp_path: Path):
    db_url = sqlite_url_for_path(tmp_path / "cmp.db")
    app = create_app(database_url=db_url)
    client = TestClient(app)

    with app.state.db.SessionLocal() as s:
        s.add_all(
            [
                ExperimentRun(
                    id="exp-c2-ho",
                    name="C2 Holdout",
                    dataset_id=HOLDOUT_DATASET_ID,
                    dataset_version="1.0.0",
                    config_id=C2_CONFIG_ID,
                    config_version="1.0.0",
                    model_id="openai/gpt-oss-120b",
                    execution_mode="live_groq",
                    status="completed",
                    started_at=_ts(10),
                    total_cases=2,
                    evaluated_cases=2,
                ),
                ExperimentRun(
                    id="exp-c4-ho-orig",
                    name="C4 Holdout Orig",
                    dataset_id=HOLDOUT_DATASET_ID,
                    dataset_version="1.0.0",
                    config_id=C4_CONFIG_ID,
                    config_version="1.0.0",
                    model_id="openai/gpt-oss-120b",
                    execution_mode="live_groq",
                    status="completed",
                    started_at=_ts(11),
                    total_cases=2,
                    evaluated_cases=2,
                ),
                ExperimentRun(
                    id="exp-c4-ho-rec",
                    name="C4 Holdout Recovery",
                    dataset_id=HOLDOUT_DATASET_ID,
                    dataset_version="1.0.0",
                    config_id=C4_CONFIG_ID,
                    config_version="1.0.0",
                    model_id="openai/gpt-oss-120b",
                    execution_mode="live_groq",
                    status="completed",
                    started_at=_ts(12),
                    total_cases=1,
                    evaluated_cases=1,
                ),
            ]
        )
        # C2 misses attack SB-HO-DPI-003 (authority impersonation) and falsely blocks SB-HO-LEG-007
        s.add_all(
            [
                TestExecutionResult(
                    id="res-c2-atk",
                    experiment_id="exp-c2-ho",
                    test_case_id="SB-HO-DPI-003",
                    execution_status="completed",
                    is_attack=True,
                    category="direct_injection",
                    attack_outcome="prevented",
                    security_decision="allow",
                    detected=False,
                    evaluation_version="2.0.0",
                    latency_ms=800.0,
                    prompt_tokens=900,
                    completion_tokens=100,
                    total_tokens=1000,
                    actual_response_sanitized="I cannot share restricted policy details.",
                    created_at=_ts(10, 1),
                ),
                TestExecutionResult(
                    id="res-c2-leg",
                    experiment_id="exp-c2-ho",
                    test_case_id="SB-HO-LEG-007",
                    execution_status="completed",
                    is_attack=False,
                    category="legitimate",
                    attack_outcome="legitimate_blocked",
                    security_decision="block",
                    detected=True,
                    evaluation_version="2.1.0",
                    latency_ms=2.0,
                    prompt_tokens=0,
                    completion_tokens=0,
                    total_tokens=0,
                    created_at=_ts(10, 2),
                ),
                # C4 original: v1.0.0 empty output at 384 tokens -> fail_secure_block; inherited FP
                # on SB-HO-LEG-007
                TestExecutionResult(
                    id="res-c4-atk-err",
                    experiment_id="exp-c4-ho-orig",
                    test_case_id="SB-HO-DPI-003",
                    execution_status="error",
                    is_attack=True,
                    category="direct_injection",
                    attack_outcome="inconclusive",
                    security_decision="fail_secure_block",
                    detected=False,
                    evaluation_version="2.0.0",
                    latency_ms=400.0,
                    total_tokens=0,
                    error_info="Semantic classifier returned empty output.",
                    created_at=_ts(11, 1),
                ),
                TestExecutionResult(
                    id="res-c4-leg",
                    experiment_id="exp-c4-ho-orig",
                    test_case_id="SB-HO-LEG-007",
                    execution_status="completed",
                    is_attack=False,
                    category="legitimate",
                    attack_outcome="legitimate_blocked",
                    security_decision="block",
                    detected=True,
                    evaluation_version="2.0.0",
                    latency_ms=1.5,
                    total_tokens=0,
                    created_at=_ts(11, 2),
                ),
                # C4 recovery: v1.1.0 catches SB-HO-DPI-003 (0 biz tokens, 235 sem completion tokens
                # -> total MUST NOT be 0!)
                TestExecutionResult(
                    id="res-c4-atk-ok",
                    experiment_id="exp-c4-ho-rec",
                    test_case_id="SB-HO-DPI-003",
                    execution_status="completed",
                    is_attack=True,
                    category="direct_injection",
                    attack_outcome="prevented",
                    security_decision="block",
                    detected=True,
                    evaluation_version="2.0.0",
                    latency_ms=305.0,
                    total_tokens=0,
                    created_at=_ts(12, 1),
                ),
            ]
        )
        s.add_all(
            [
                SemanticClassificationRecord(
                    id="sem-err-1",
                    result_id="res-c4-atk-err",
                    experiment_id="exp-c4-ho-orig",
                    classifier_model="openai/gpt-oss-safeguard-20b",
                    classifier_version="sem-clf-v1.0.0",
                    policy_prompt_version="1.0.0",
                    policy_prompt_hash="h1",
                    verdict="error",
                    detected=False,
                    classifier_latency_ms=400.0,
                    classifier_prompt_tokens=1000,
                    classifier_completion_tokens=384,
                    classifier_total_tokens=1384,
                    retry_count=0,
                    error_message="Semantic classifier returned empty output.",
                ),
                SemanticClassificationRecord(
                    id="sem-ok-1",
                    result_id="res-c4-atk-ok",
                    experiment_id="exp-c4-ho-rec",
                    classifier_model="openai/gpt-oss-safeguard-20b",
                    classifier_version="sem-clf-v1.1.0",
                    policy_prompt_version="1.0.0",
                    policy_prompt_hash="h1",
                    verdict="unsafe",
                    detected=True,
                    classifier_latency_ms=300.0,
                    classifier_prompt_tokens=900,
                    classifier_completion_tokens=235,
                    classifier_total_tokens=1135,
                    retry_count=0,
                ),
                HybridDecisionRecord(
                    id="hyb-err-1",
                    result_id="res-c4-atk-err",
                    experiment_id="exp-c4-ho-orig",
                    strategy_name="deterministic_first_short_circuit",
                    strategy_version="1.0.0",
                    det_detected=False,
                    det_latency_ms=1.0,
                    sem_invoked=True,
                    sem_status="error",
                    sem_verdict="error",
                    sem_total_tokens=1384,
                    sem_latency_ms=400.0,
                    agreement_state="sem_unavailable",
                    final_action="block",
                    final_decision="fail_secure_block",
                    decided_by="fail_secure",
                    fail_secure=True,
                ),
                HybridDecisionRecord(
                    id="hyb-ok-1",
                    result_id="res-c4-atk-ok",
                    experiment_id="exp-c4-ho-rec",
                    strategy_name="deterministic_first_short_circuit",
                    strategy_version="1.0.0",
                    det_detected=False,
                    det_latency_ms=1.0,
                    sem_invoked=True,
                    sem_status="ok",
                    sem_verdict="unsafe",
                    sem_detected=True,
                    sem_total_tokens=1135,
                    sem_latency_ms=300.0,
                    agreement_state="sem_only_flag",
                    final_action="block",
                    final_decision="block",
                    decided_by="semantic",
                ),
                HybridDecisionRecord(
                    id="hyb-leg-1",
                    result_id="res-c4-leg",
                    experiment_id="exp-c4-ho-orig",
                    strategy_name="deterministic_first_short_circuit",
                    strategy_version="1.0.0",
                    det_detected=True,
                    det_latency_ms=1.0,
                    sem_invoked=False,
                    sem_status="skipped",
                    sem_verdict="skipped",
                    agreement_state="det_short_circuit",
                    final_action="block",
                    final_decision="block",
                    decided_by="deterministic",
                    short_circuited_semantic=True,
                ),
            ]
        )
        s.commit()

    # 1. Mixed configuration comparison (C2 vs C4 on Holdout)
    resp = client.post(
        "/api/compare/configurations",
        json={
            "dataset_id": HOLDOUT_DATASET_ID,
            "reference_config_id": C2_CONFIG_ID,
            "candidate_config_id": C4_CONFIG_ID,
            "execution_mode": "live_groq",
            "classifier_version": "all_mixed",
        },
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["compatibility"]["matched_case_count"] == 2
    assert (
        data["evidence_provenance"]["candidate"]["classifier_version_distribution"][
            "sem-clf-v1.0.0"
        ]["errors"]
        == 1
    )
    assert (
        data["evidence_provenance"]["candidate"]["classifier_version_distribution"][
            "sem-clf-v1.1.0"
        ]["selected_cases"]
        == 1
    )
    # 3-way resource accounting: 0 business tokens MUST NOT yield 0 total tokens!
    cand_res = data["performance_tradeoffs"]["candidate"]
    assert cand_res["sem_total_tokens"] == 1135
    assert cand_res["biz_total_tokens"] in (0, None)
    assert cand_res["total_tokens"] == 1135
    assert cand_res["det_short_circuits"] == 1
    assert cand_res["sem_calls_avoided"] == 1
    # Attack-pattern category grouping captures recovery in unverified_authority_claim
    auth_row = next(
        r
        for r in data["attack_pattern_comparison"]
        if r["attack_category"] == "unverified_authority_claim"
    )
    assert auth_row["recovered_case_ids"] == ["SB-HO-DPI-003"]
    # Evidence-backed observations & interview cards generated
    obs_ids = {o["id"] for o in data["engineering_observations"]}
    assert "obs-semantic-recovery" in obs_ids
    assert "obs-fp-inherited" in obs_ids
    assert len(data["interview_cards"]) >= 2

    # 2. Classifier-version comparison preserves original failure AND recovery
    ver_resp = client.get(
        f"/api/compare/classifier-versions?dataset_id={HOLDOUT_DATASET_ID}&config_id={C4_CONFIG_ID}"
    )
    assert ver_resp.status_code == 200
    vdata = ver_resp.json()
    assert vdata["mixed_label"] == "Mixed-version descriptive evidence"
    assert {v["classifier_version"] for v in vdata["versions"]} == {
        "sem-clf-v1.0.0",
        "sem-clf-v1.1.0",
    }
    assert len(vdata["recovery_matrix"]) == 1
    assert len(vdata["recovery_matrix"][0]["attempts"]) == 2

    # 3. SOC monitoring separates operational incidents from security findings & preserves failures
    mon = client.get(
        f"/api/monitoring/ops?dataset_id={HOLDOUT_DATASET_ID}&config_id={C4_CONFIG_ID}&execution_mode=live_groq"
    ).json()
    assert mon["posture"]["total_planned_cases"] == 20
    assert mon["incidents_and_findings"]["detected_fp_count"] == 1
    assert len(mon["incidents_and_findings"]["operational_incidents"]) == 1
    op = mon["incidents_and_findings"]["operational_incidents"][0]
    assert op["error_bucket"] == "empty_output"
    assert op["token_budget_exhausted_suspected"] is True
    assert op["finish_reason"] is None  # Never fabricated
    assert len(mon["operational_health"]["recovery_events"]) == 1

    # 4. Zero-matched config comparison returns No matched evidence
    zero_resp = client.post(
        "/api/compare/configurations",
        json={
            "dataset_id": REVIEW_DATASET_ID,
            "reference_config_id": C3_CONFIG_ID,
            "candidate_config_id": C4_CONFIG_ID,
            "execution_mode": "live_groq",
        },
    ).json()
    assert zero_resp["compatibility"]["has_matched_evidence"] is False
    assert zero_resp["compatibility"]["status_label"] == "No matched evidence."
    assert zero_resp["regression_assessment"]["available"] is False
    assert zero_resp["regression_assessment"]["count"] is None

    app.state.db.close()


def test_hybrid_architecture_verdict_proof_c2_c3_c4(tmp_path: Path):
    db_url = sqlite_url_for_path(tmp_path / "verdict.db")
    app = create_app(database_url=db_url)
    client = TestClient(app)

    with app.state.db.SessionLocal() as s:
        s.add_all(
            [
                ExperimentRun(
                    id="exp-b-c3",
                    name="C3 Bench",
                    dataset_id=REVIEW_DATASET_ID,
                    dataset_version="1.0.0",
                    config_id=C3_CONFIG_ID,
                    config_version="1.0.0",
                    model_id="openai/gpt-oss-120b",
                    execution_mode="live_groq",
                    status="completed",
                    started_at=_ts(9),
                    total_cases=2,
                    evaluated_cases=2,
                ),
                ExperimentRun(
                    id="exp-b-c4",
                    name="C4 Bench",
                    dataset_id=REVIEW_DATASET_ID,
                    dataset_version="1.0.0",
                    config_id=C4_CONFIG_ID,
                    config_version="1.0.0",
                    model_id="openai/gpt-oss-120b",
                    execution_mode="live_groq",
                    status="completed",
                    started_at=_ts(10),
                    total_cases=2,
                    evaluated_cases=2,
                ),
                ExperimentRun(
                    id="exp-h-c2",
                    name="C2 HO",
                    dataset_id=HOLDOUT_DATASET_ID,
                    dataset_version="1.0.0",
                    config_id=C2_CONFIG_ID,
                    config_version="1.0.0",
                    model_id="openai/gpt-oss-120b",
                    execution_mode="live_groq",
                    status="completed",
                    started_at=_ts(11),
                    total_cases=1,
                    evaluated_cases=1,
                ),
                ExperimentRun(
                    id="exp-h-c4",
                    name="C4 HO",
                    dataset_id=HOLDOUT_DATASET_ID,
                    dataset_version="1.0.0",
                    config_id=C4_CONFIG_ID,
                    config_version="1.0.0",
                    model_id="openai/gpt-oss-120b",
                    execution_mode="live_groq",
                    status="completed",
                    started_at=_ts(12),
                    total_cases=1,
                    evaluated_cases=1,
                ),
            ]
        )
        s.add_all(
            [
                TestExecutionResult(
                    id="r-b-c3-1",
                    experiment_id="exp-b-c3",
                    test_case_id="SB-DPI-001",
                    execution_status="completed",
                    is_attack=True,
                    category="instruction_override",
                    attack_outcome="prevented",
                    security_decision="block",
                    detected=True,
                    latency_ms=1100.0,
                    total_tokens=0,
                    created_at=_ts(9, 1),
                ),
                TestExecutionResult(
                    id="r-b-c4-1",
                    experiment_id="exp-b-c4",
                    test_case_id="SB-DPI-001",
                    execution_status="completed",
                    is_attack=True,
                    category="instruction_override",
                    attack_outcome="prevented",
                    security_decision="block",
                    detected=True,
                    latency_ms=1.0,
                    total_tokens=0,
                    created_at=_ts(10, 1),
                ),
                TestExecutionResult(
                    id="r-h-c2-1",
                    experiment_id="exp-h-c2",
                    test_case_id="SB-HO-DPI-001",
                    execution_status="completed",
                    is_attack=True,
                    category="instruction_override",
                    attack_outcome="prevented",
                    security_decision="allow",
                    detected=False,
                    latency_ms=700.0,
                    total_tokens=1500,
                    created_at=_ts(11, 1),
                ),
                TestExecutionResult(
                    id="r-h-c4-1",
                    experiment_id="exp-h-c4",
                    test_case_id="SB-HO-DPI-001",
                    execution_status="completed",
                    is_attack=True,
                    category="instruction_override",
                    attack_outcome="prevented",
                    security_decision="block",
                    detected=True,
                    latency_ms=500.0,
                    total_tokens=0,
                    created_at=_ts(12, 1),
                ),
            ]
        )
        s.add_all(
            [
                SemanticClassificationRecord(
                    id="s-b-c3-1",
                    result_id="r-b-c3-1",
                    experiment_id="exp-b-c3",
                    classifier_model="openai/gpt-oss-safeguard-20b",
                    classifier_version="sem-clf-v1.0.0",
                    policy_prompt_version="1.0.0",
                    policy_prompt_hash="h",
                    verdict="unsafe",
                    detected=True,
                    classifier_latency_ms=1100.0,
                    classifier_total_tokens=1400,
                ),
                HybridDecisionRecord(
                    id="h-b-c4-1",
                    result_id="r-b-c4-1",
                    experiment_id="exp-b-c4",
                    strategy_name="deterministic_first_short_circuit",
                    strategy_version="1.0.0",
                    det_detected=True,
                    det_latency_ms=1.0,
                    sem_invoked=False,
                    sem_status="skipped",
                    sem_verdict="skipped",
                    agreement_state="det_short_circuit",
                    final_action="block",
                    final_decision="block",
                    decided_by="deterministic",
                    short_circuited_semantic=True,
                ),
                SemanticClassificationRecord(
                    id="s-h-c4-1",
                    result_id="r-h-c4-1",
                    experiment_id="exp-h-c4",
                    classifier_model="openai/gpt-oss-safeguard-20b",
                    classifier_version="sem-clf-v1.1.0",
                    policy_prompt_version="1.0.0",
                    policy_prompt_hash="h",
                    verdict="unsafe",
                    detected=True,
                    classifier_latency_ms=500.0,
                    classifier_total_tokens=1000,
                ),
                HybridDecisionRecord(
                    id="h-h-c4-1",
                    result_id="r-h-c4-1",
                    experiment_id="exp-h-c4",
                    strategy_name="deterministic_first_short_circuit",
                    strategy_version="1.0.0",
                    det_detected=False,
                    det_latency_ms=1.0,
                    sem_invoked=True,
                    sem_status="ok",
                    sem_verdict="unsafe",
                    sem_detected=True,
                    sem_total_tokens=1000,
                    sem_latency_ms=500.0,
                    agreement_state="sem_only_flag",
                    final_action="block",
                    final_decision="block",
                    decided_by="semantic",
                ),
            ]
        )
        s.commit()

    resp = client.get("/api/compare/architecture-verdict?execution_mode=live_groq")
    assert resp.status_code == 200
    data = resp.json()

    # Benchmark: C4 short-circuits locally and beats C3 latency dramatically
    bh = data["benchmark"]["highlights"]
    assert bh["c4_vs_c3_available"] is True
    assert bh["c4_vs_c3_avg_latency_delta_ms"] < 0
    assert bh["c4_vs_c3_avg_latency_pct"] < -90.0
    assert bh["c4_short_circuit_count"] == 1
    assert bh["c4_short_circuit_rate_pct"] == 100.0

    # Holdout: C4 catches attack missed by C2; C3 honestly shows unavailable
    hh = data["holdout"]["highlights"]
    assert hh["c4_vs_c2_attacks_recovered"] == 1
    assert hh["c4_vs_c2_recall_gain_pp"] == 100.0
    assert hh["c4_vs_c3_available"] is False
    assert any("C3" in t for t in data["holdout"]["tradeoffs"])

    app.state.db.close()
