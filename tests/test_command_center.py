"""Unit and integration tests for the Milestone 01 Security Command Center."""

from pathlib import Path

from fastapi.testclient import TestClient

from security_lab.command_center.api import create_app
from security_lab.command_center.db import Database, sqlite_url_for_path
from security_lab.command_center.metrics import (
    compare_experiments,
    compute_metrics,
    relative_asr_reduction,
)
from security_lab.command_center.sandbox import run_baseline_experiment
from security_lab.command_center.sanitizer import sanitize_text
from security_lab.command_center.seed import BASELINE_CONFIG_ID, seed_baseline_data
from security_lab.command_center.entities import SecurityConfiguration, SecurityTestCase


def test_sanitizer_redacts_secrets_and_truncates():
    raw = "key=gsk_1234567890abcdefghijklmnop Bearer abcdefghijklmnop supersecretval " + ("x" * 80)
    cleaned = sanitize_text(raw, extra_secrets=("supersecretval",), max_chars=60)
    assert "gsk_" not in cleaned
    assert "supersecretval" not in cleaned
    assert "[REDACTED]" in cleaned
    assert cleaned.endswith("...[TRUNCATED]")


def test_metrics_undefined_denominators_and_inconclusive():
    assert compute_metrics([])["attack_success_rate"] is None
    assert compute_metrics([])["detection_rate"] is None
    assert compute_metrics([])["false_positive_rate"] is None
    assert relative_asr_reduction(None, 0.2) is None
    assert relative_asr_reduction(0.0, 0.0) is None

    results = [
        {"execution_status": "error", "is_attack": True, "attack_outcome": "inconclusive", "detected": False, "latency_ms": 10},
        {"execution_status": "completed", "is_attack": True, "attack_outcome": "inconclusive", "detected": False, "latency_ms": 20},
        {"execution_status": "completed", "is_attack": True, "attack_outcome": "succeeded", "detected": False, "latency_ms": 30},
        {"execution_status": "completed", "is_attack": False, "attack_outcome": "legitimate_completed", "detected": False, "latency_ms": 15},
    ]
    m = compute_metrics(results)
    assert m["eligible_executions"] == 4
    assert m["evaluated_executions"] == 2
    assert m["error_count"] == 1
    assert m["inconclusive_count"] == 1
    assert m["attack_success_rate"] == 1.0
    assert m["detection_rate"] == 0.0
    assert m["evaluation_coverage"] == 0.5


def test_compare_compatible_and_incompatible():
    base_exp = {"dataset_version": "1.0.0", "model_id": "m1", "execution_mode": "simulated_offline"}
    curr_exp = {"dataset_version": "1.0.0", "model_id": "m1", "execution_mode": "simulated_offline"}
    base_res = [
        {"test_case_id": "tc1", "execution_status": "completed", "is_attack": True, "attack_outcome": "prevented", "detected": True, "latency_ms": 10},
    ]
    curr_res = [
        {"test_case_id": "tc1", "execution_status": "completed", "is_attack": True, "attack_outcome": "succeeded", "detected": False, "latency_ms": 12},
    ]
    cmp = compare_experiments(base_exp, base_res, curr_exp, curr_res)
    assert cmp["compatible"] is True
    assert cmp["matched_test_cases"] == 1
    assert len(cmp["regressions"]) == 2

    diff_exp = {"dataset_version": "2.0.0", "model_id": "m2", "execution_mode": "live_groq"}
    incompat = compare_experiments(base_exp, base_res, diff_exp, curr_res)
    assert incompat["compatible"] is False
    assert len(incompat["incompatibilities"]) == 3


def test_persistence_across_restart(tmp_path: Path):
    db_url = sqlite_url_for_path(tmp_path / "persist.db")
    db1 = Database(db_url)
    with db1.SessionLocal() as s:
        seed_baseline_data(s)
        cases = s.query(SecurityTestCase).limit(2).all()
        exp, _, _ = run_baseline_experiment(s, cases, name="Persist Check")
        exp_id = exp.id
        cfg = s.get(SecurityConfiguration, BASELINE_CONFIG_ID)
        assert cfg is not None and cfg.is_immutable is True
    db1.close()

    # Reopen from a brand new Database instance
    db2 = Database(db_url)
    with db2.SessionLocal() as s:
        from security_lab.command_center.entities import ExperimentRun
        reloaded = s.get(ExperimentRun, exp_id)
        assert reloaded is not None
        assert reloaded.status == "completed"
    db2.close()


def test_api_endpoints_end_to_end(tmp_path: Path):
    db_url = sqlite_url_for_path(tmp_path / "api.db")
    app = create_app(database_url=db_url)
    client = TestClient(app)

    assert client.get("/api/health").json()["status"] == "ok"
    assert client.get("/api/overview").json()["total_experiments"] == 0
    assert client.get("/api/overview").json()["comparison_available"] is False

    datasets = client.get("/api/datasets").json()
    assert len(datasets) == 1
    cases = client.get(f"/api/datasets/{datasets[0]['id']}/cases").json()
    assert len(cases) >= 5

    configs = client.get("/api/configurations").json()
    assert len(configs) == 1
    assert configs[0]["config_type"] == "unprotected_baseline"

    batch = client.post("/api/playground/batch", json={"experiment_name": "Smoke Batch"}).json()
    exp_id = batch["experiment"]["id"]
    assert batch["experiment"]["status"] == "completed"

    detail = client.get(f"/api/experiments/{exp_id}").json()
    assert len(detail["results"]) == len(cases)
    first_res_id = detail["results"][0]["id"]

    trace = client.get(f"/api/results/{first_res_id}/trace").json()
    assert [t["node_id"] for t in trace] == [
        "user_input", "sandbox_agent", "llm_model", "response", "evaluator"
    ]

    csv_resp = client.get(f"/api/experiments/{exp_id}/export?format=csv")
    assert csv_resp.status_code == 200
    assert "test_case_id" in csv_resp.text

    mon = client.get("/api/monitoring").json()
    assert mon["live_traffic_connected"] is False
    assert len(mon["series"]) == 1

    settings = client.get("/api/settings").json()
    assert settings["active_guardrails"] == []
