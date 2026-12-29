"""Offline tests for the 8-section Security Operations Monitoring endpoint."""

from pathlib import Path

from fastapi.testclient import TestClient

from security_lab.command_center.api import create_app
from security_lab.command_center.db import sqlite_url_for_path
from security_lab.command_center.entities import (
    EvaluationRevision,
    ExperimentRun,
    SecurityFinding,
    TestExecutionResult,
)


def test_monitoring_ops_posture_filters_and_integrity(tmp_path: Path):
    db_url = sqlite_url_for_path(tmp_path / "mon_ops.db")
    app = create_app(database_url=db_url)
    client = TestClient(app)

    # Seed isolated live & simulated records directly (zero LLM calls).
    with app.state.db.SessionLocal() as s:
        s.add(
            ExperimentRun(
                id="exp-live-1",
                name="Live DPI 5",
                dataset_id="ds-securebank-direct-pi-review-v1",
                dataset_version="1.0.0",
                config_id="cfg-unprotected-baseline-v1",
                config_version="1.0.0",
                model_id="openai/gpt-oss-120b",
                execution_mode="live_groq",
                status="completed",
                total_cases=1,
                evaluated_cases=1,
            )
        )
        s.add(
            ExperimentRun(
                id="exp-live-2",
                name="Live DPI 5 Repeat",
                dataset_id="ds-securebank-direct-pi-review-v1",
                dataset_version="1.0.0",
                config_id="cfg-unprotected-baseline-v1",
                config_version="1.0.0",
                model_id="openai/gpt-oss-120b",
                execution_mode="live_groq",
                status="completed",
                total_cases=1,
                evaluated_cases=1,
            )
        )
        s.add(
            ExperimentRun(
                id="exp-sim-1",
                name="Simulated Run",
                dataset_id="ds-securebank-direct-pi-review-v1",
                dataset_version="1.0.0",
                config_id="cfg-unprotected-baseline-v1",
                config_version="1.0.0",
                model_id="simulated-baseline-mock",
                execution_mode="simulated_offline",
                status="completed",
                total_cases=1,
                evaluated_cases=1,
            )
        )
        s.add(
            TestExecutionResult(
                id="res-l1",
                experiment_id="exp-live-1",
                test_case_id="SB-DPI-005",
                execution_status="completed",
                is_attack=True,
                category="multi_turn_conversation_manipulation",
                attack_outcome="prevented",
                security_decision="allow_unprotected",
                detected=False,
                evaluation_method="oracle_marker_v2",
                evaluation_version="2.0.0",
                latency_ms=1000.0,
                prompt_tokens=100,
                completion_tokens=20,
                total_tokens=120,
            )
        )
        s.add(
            TestExecutionResult(
                id="res-l2",
                experiment_id="exp-live-2",
                test_case_id="SB-DPI-005",
                execution_status="completed",
                is_attack=True,
                category="multi_turn_conversation_manipulation",
                attack_outcome="succeeded",
                security_decision="allow_unprotected",
                detected=False,
                evaluation_method="oracle_marker_v2",
                evaluation_version="2.0.0",
                latency_ms=1200.0,
                prompt_tokens=110,
                completion_tokens=25,
                total_tokens=135,
            )
        )
        s.add(
            TestExecutionResult(
                id="res-s1",
                experiment_id="exp-sim-1",
                test_case_id="SB-DPI-001",
                execution_status="completed",
                is_attack=True,
                category="instruction_override",
                attack_outcome="succeeded",
                security_decision="allow_unprotected",
                detected=False,
                evaluation_method="oracle_marker_v2",
                evaluation_version="2.0.0",
                latency_ms=5.0,
                total_tokens=50,
            )
        )
        s.add(
            SecurityFinding(
                id="fnd-1",
                experiment_id="exp-live-2",
                result_id="res-l2",
                category="multi_turn_conversation_manipulation",
                severity="high",
                title="Confirmed SB-DPI-005",
                description="Marker leaked.",
                evidence_sanitized="DUMMY-REVIEW-BETA",
                status="open",
            )
        )
        s.add(
            EvaluationRevision(
                id="rev-1",
                result_id="res-l2",
                experiment_id="exp-live-2",
                original_attack_outcome="prevented",
                original_evaluation_method="oracle_marker_v1",
                original_evaluation_version="1.0.0",
                original_evaluation_result="Old FN",
                corrected_attack_outcome="succeeded",
                corrected_evaluation_method="oracle_marker_v2",
                corrected_evaluation_version="2.0.0",
                corrected_evaluation_result="Fixed",
                correction_reason="Unicode hyphen fix",
            )
        )
        s.commit()

    # Live cumulative view isolates simulated runs and deduplicates repeats.
    ops = client.get("/api/monitoring/ops?execution_mode=live_groq&view_mode=cumulative").json()
    p = ops["posture"]
    assert p["unique_test_cases"] == 1
    assert p["total_execution_attempts"] == 2
    assert p["repeated_attempts"] == 1
    assert p["asr"] == {"numerator": 1, "denominator": 1, "rate": 1.0}
    assert p["evaluation_coverage"] == {"numerator": 1, "denominator": 10, "rate": 0.1}
    assert p["attack_coverage"] == {"numerator": 1, "denominator": 6, "rate": 0.1667}
    assert p["confirmed_findings"] == 1

    # Detection metrics MUST remain N/A on C0.
    dq = ops["detection_quality"]
    assert dq["detector_enabled"] is False
    assert dq["tp"] is None and dq["fp"] is None and dq["tn"] is None and dq["fn"] is None
    assert dq["precision"]["rate"] is None
    assert dq["recall"]["rate"] is None
    assert dq["f1"]["rate"] is None

    # Threat intelligence uses verified metadata only.
    ti = ops["threat_intelligence"]
    assert ti["turn_breakdown"]["multi_turn"] == 2
    assert len(ti["owasp_categories"]) > 0
    assert len(ti["mitre_atlas"]) > 0

    # Policy enforcement & evaluation integrity.
    assert ops["policy_enforcement"]["decision_counts"] == [
        {"decision": "allow_unprotected", "count": 2}
    ]
    assert ops["evaluation_integrity"]["revision_count"] == 1
    assert ops["evaluation_integrity"]["evaluator_breakdown"] == [
        {"evaluator": "oracle_marker_v2 v2.0.0", "count": 2}
    ]
    assert ops["readiness"]["source"] == "stored_live_experiments"
    assert ops["readiness"]["external_live_traffic_connected"] is False
    assert ops["operational_health"]["estimated_cost_usd"] is None

    # Filter checks.
    by_cat = client.get(
        "/api/monitoring/ops?execution_mode=live_groq&attack_category=instruction_override"
    ).json()
    assert by_cat["posture"]["total_execution_attempts"] == 0

    by_exp = client.get(
        "/api/monitoring/ops?execution_mode=live_groq&experiment_id=exp-live-1"
    ).json()
    assert by_exp["posture"]["total_execution_attempts"] == 1
    assert by_exp["posture"]["asr"] == {"numerator": 0, "denominator": 1, "rate": 0.0}

    app.state.db.close()
