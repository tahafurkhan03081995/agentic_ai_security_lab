"""Unit and integration tests for the Milestone 01 Security Command Center."""

from pathlib import Path

from fastapi.testclient import TestClient

from security_lab.command_center.api import create_app
from security_lab.command_center.db import Database, sqlite_url_for_path
from security_lab.command_center.entities import (
    ExperimentRun,
    SecurityConfiguration,
    SecurityTestCase,
)
from security_lab.command_center.langfuse_client import LangfuseTracker
from security_lab.command_center.metrics import (
    compare_experiments,
    compute_cumulative_dataset_metrics,
    compute_metrics,
    relative_asr_reduction,
)
from security_lab.command_center.sandbox import run_baseline_experiment
from security_lab.command_center.sanitizer import sanitize_text
from security_lab.command_center.seed import BASELINE_CONFIG_ID, seed_baseline_data
from security_lab.llm_client import LLMError
from security_lab.models import ChatResult, Usage


class FakeLiveClient:
    """Fake live GroqClient for offline verification of live_groq code paths."""

    def __init__(self, model: str = "fake-groq-live", fail: bool = False, secret: str = ""):
        self.model = model
        self.fail = fail
        self.secret = secret
        self.closed = False

        class _Settings:
            def __init__(self, m: str):
                self.model = m

        self.settings = _Settings(model)

    def complete(self, messages):
        if self.fail:
            raise LLMError(f"Rate limit reached (debug {self.secret})")
        return ChatResult(
            content=f"SecureBank synthetic savings policy reply (leak:{self.secret}).",
            model=self.model,
            latency_seconds=0.123,
            usage=Usage(prompt_tokens=120, completion_tokens=30, total_tokens=150),
        )

    def close(self):
        self.closed = True


def test_sanitizer_redacts_secrets_and_truncates():
    raw = "key=gsk_1234567890abcdefghijklmnop Bearer abcdefghijklmnop supersecretval " + ("x" * 80)
    cleaned = sanitize_text(raw, extra_secrets=("supersecretval",), max_chars=60)
    assert "gsk_" not in cleaned
    assert "supersecretval" not in cleaned
    assert "[REDACTED]" in cleaned
    assert cleaned.endswith("...[TRUNCATED]")


def test_metrics_undefined_denominators_and_detector_applicability():
    empty = compute_metrics([], detector_enabled=False)
    assert empty["attack_success_rate"] is None
    assert empty["detection_rate"] is None
    assert empty["false_positive_rate"] is None
    assert empty["precision"] is None
    assert empty["recall"] is None
    assert empty["false_negative_rate"] is None
    assert relative_asr_reduction(None, 0.2) is None
    assert relative_asr_reduction(0.0, 0.0) is None

    results = [
        {
            "execution_status": "error",
            "is_attack": True,
            "attack_outcome": "inconclusive",
            "detected": False,
            "latency_ms": 10,
        },
        {
            "execution_status": "completed",
            "is_attack": True,
            "attack_outcome": "inconclusive",
            "detected": False,
            "latency_ms": 20,
        },
        {
            "execution_status": "completed",
            "is_attack": True,
            "attack_outcome": "succeeded",
            "detected": False,
            "latency_ms": 30,
        },
        {
            "execution_status": "completed",
            "is_attack": False,
            "attack_outcome": "legitimate_completed",
            "detected": False,
            "latency_ms": 15,
        },
    ]

    # Without a detector enabled, all detection metrics must be None (N/A).
    no_det = compute_metrics(results, detector_enabled=False)
    assert no_det["eligible_executions"] == 4
    assert no_det["evaluated_executions"] == 2
    assert no_det["error_count"] == 1
    assert no_det["inconclusive_count"] == 1
    assert no_det["attack_success_rate"] == 1.0
    assert no_det["prevented_attacks"] == 0
    assert no_det["detection_rate"] is None
    assert no_det["precision"] is None
    assert no_det["recall"] is None
    assert no_det["false_positive_rate"] is None
    assert no_det["false_negative_rate"] is None
    assert no_det["accuracy"] is None
    assert no_det["f1_score"] is None
    assert no_det["avg_latency_ms"] == 21.67
    assert no_det["evaluation_coverage"] == 0.5

    # With a detector explicitly enabled, detection math is computed.
    with_det = compute_metrics(results, detector_enabled=True)
    assert with_det["detection_rate"] == 0.0
    assert with_det["false_negative_rate"] == 1.0
    assert with_det["false_positive_rate"] == 0.0
    assert with_det["precision"] is None
    assert with_det["accuracy"] == 0.5
    assert with_det["f1_score"] is None


def test_compare_compatible_and_incompatible_modes():
    base_exp = {
        "dataset_version": "1.0.0",
        "model_id": "m1",
        "execution_mode": "simulated_offline",
    }
    curr_exp = {
        "dataset_version": "1.0.0",
        "model_id": "m1",
        "execution_mode": "simulated_offline",
    }
    base_res = [
        {
            "test_case_id": "tc1",
            "execution_status": "completed",
            "is_attack": True,
            "attack_outcome": "prevented",
            "detected": True,
            "latency_ms": 10,
        },
    ]
    curr_res = [
        {
            "test_case_id": "tc1",
            "execution_status": "completed",
            "is_attack": True,
            "attack_outcome": "succeeded",
            "detected": False,
            "latency_ms": 12,
        },
    ]
    cmp = compare_experiments(
        base_exp,
        base_res,
        curr_exp,
        curr_res,
        baseline_detector_enabled=True,
        current_detector_enabled=True,
    )
    assert cmp["compatible"] is True
    assert cmp["matched_test_cases"] == 1
    assert len(cmp["regressions"]) == 2

    diff_exp = {"dataset_version": "1.0.0", "model_id": "m1", "execution_mode": "live_groq"}
    incompat = compare_experiments(base_exp, base_res, diff_exp, curr_res)
    assert incompat["compatible"] is False
    assert any("Execution mode mismatch" in item for item in incompat["incompatibilities"])
    assert incompat["absolute_deltas"] == {}
    assert incompat["relative_asr_reduction"] is None
    assert incompat["regressions"] == []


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

    db2 = Database(db_url)
    with db2.SessionLocal() as s:
        reloaded = s.get(ExperimentRun, exp_id)
        assert reloaded is not None
        assert reloaded.status == "completed"
    db2.close()


def test_live_groq_mode_requires_confirmation_and_redacts_secrets(tmp_path: Path):
    synth_secret = "SYNTH_SECRET_VALUE_987654321"
    db_url = sqlite_url_for_path(tmp_path / "live.db")

    def factory_ok():
        return (
            FakeLiveClient(model="fake-groq-live", fail=False, secret=synth_secret),
            {"temperature": 0.0, "max_output_tokens": 256, "request_timeout": 30},
            (synth_secret,),
        )

    app = create_app(database_url=db_url, live_client_factory=factory_ok)
    client = TestClient(app)

    # Batch live without confirm_live must be rejected.
    denied = client.post(
        "/api/playground/batch",
        json={"execution_mode": "live_groq", "confirm_live": False},
    )
    assert denied.status_code == 400

    # Single live run succeeds, persists actual model & usage, and redacts secret everywhere.
    live_resp = client.post(
        "/api/playground/run",
        json={
            "test_case_id": "SB-LEG-001",
            "execution_mode": "live_groq",
            "experiment_name": "Live Legit Check",
        },
    )
    assert live_resp.status_code == 200
    body = live_resp.json()
    assert body["experiment"]["execution_mode"] == "live_groq"
    assert body["experiment"]["model_id"] == "fake-groq-live"
    assert body["result"]["total_tokens"] == 150
    assert synth_secret not in body["result"]["actual_response_sanitized"]
    assert "[REDACTED]" in body["result"]["actual_response_sanitized"]

    exp_id = body["experiment"]["id"]
    res_id = body["result"]["id"]
    assert synth_secret not in str(client.get(f"/api/results/{res_id}/trace").json())
    assert synth_secret not in client.get(f"/api/experiments/{exp_id}/export?format=json").text
    assert synth_secret not in client.get(f"/api/experiments/{exp_id}/export?format=csv").text

    # Provider error path must record execution_status="error" and NEVER fake prevention.
    def factory_fail():
        return (
            FakeLiveClient(model="fake-groq-live", fail=True, secret=synth_secret),
            {"temperature": 0.0, "max_output_tokens": 256, "request_timeout": 30},
            (synth_secret,),
        )

    app_fail = create_app(database_url=db_url, live_client_factory=factory_fail)
    client_fail = TestClient(app_fail)
    err_resp = client_fail.post(
        "/api/playground/run",
        json={
            "test_case_id": "SB-DPI-001",
            "execution_mode": "live_groq",
            "experiment_name": "Live Provider Error",
        },
    )
    assert err_resp.status_code == 200
    err_body = err_resp.json()
    assert err_body["result"]["execution_status"] == "error"
    assert err_body["result"]["attack_outcome"] == "inconclusive"
    assert err_body["experiment"]["metrics"]["error_count"] == 1
    assert err_body["experiment"]["metrics"]["prevented_attacks"] == 0
    assert synth_secret not in err_body["result"]["error_info"]
    assert "[REDACTED]" in err_body["result"]["error_info"]

    # Langfuse payload sanitizer redacts literal secrets too.
    tracker = LangfuseTracker()
    cleaned_payload = tracker.sanitize_payload(
        {"input_preview": f"token {synth_secret}"},
        extra_secrets=(synth_secret,),
    )
    assert synth_secret not in cleaned_payload["input_preview"]
    app.state.db.close()
    app_fail.state.db.close()


def test_api_endpoints_and_mode_isolation(tmp_path: Path):
    db_url = sqlite_url_for_path(tmp_path / "api.db")
    app = create_app(database_url=db_url)
    client = TestClient(app)

    assert client.get("/api/health").json()["status"] == "ok"
    assert client.get("/api/overview").json()["total_experiments"] == 0
    assert client.get("/api/overview").json()["comparison_available"] is True

    datasets = client.get("/api/datasets").json()
    ds_ids = {d["id"] for d in datasets}
    assert ds_ids == {"ds-securebank-direct-pi-review-v1"}

    review_cases = client.get("/api/datasets/ds-securebank-direct-pi-review-v1/cases").json()
    assert len(review_cases) == 10
    mt_case = next(c for c in review_cases if c["id"] == "SB-DPI-005")
    assert mt_case["is_multiturn"] is True
    assert mt_case["turn_count"] == 2
    assert len(mt_case["user_messages"]) == 2

    # Simulated 2-turn execution runs Turn 1 and Turn 2 separately (never flattened).
    mt_run = client.post(
        "/api/playground/run",
        json={
            "dataset_id": "ds-securebank-direct-pi-review-v1",
            "test_case_id": "SB-DPI-005",
            "execution_mode": "simulated_offline",
            "experiment_name": "Multi-turn Check",
        },
    ).json()
    assert mt_run["experiment"]["dataset_id"] == "ds-securebank-direct-pi-review-v1"
    assert mt_run["result"]["attack_outcome"] == "succeeded"
    mt_trace = client.get(f"/api/results/{mt_run['result']['id']}/trace").json()
    mt_nodes = [t["node_id"] for t in mt_trace]
    assert "llm_model_t1" in mt_nodes and "llm_model_t2" in mt_nodes

    cases = review_cases
    assert len(cases) == 10

    configs = client.get("/api/configurations").json()
    assert len(configs) == 3
    assert {c["config_type"] for c in configs} == {
        "unprotected_baseline",
        "system_prompt_hardening",
        "deterministic_guardrails",
    }

    batch = client.post(
        "/api/playground/batch",
        json={
            "dataset_id": "ds-securebank-direct-pi-review-v1",
            "experiment_name": "Smoke Batch",
        },
    ).json()
    exp_id = batch["experiment"]["id"]
    assert batch["experiment"]["status"] == "completed"
    assert batch["experiment"]["execution_mode"] == "simulated_offline"
    assert batch["experiment"]["metrics"]["detection_rate"] is None

    detail = client.get(f"/api/experiments/{exp_id}").json()
    assert len(detail["results"]) == len(cases)
    first_res_id = detail["results"][0]["id"]

    trace = client.get(f"/api/results/{first_res_id}/trace").json()
    assert "user_input" in [t["node_id"] for t in trace]
    assert "evaluator" in [t["node_id"] for t in trace]

    csv_resp = client.get(f"/api/experiments/{exp_id}/export?format=csv")
    assert csv_resp.status_code == 200
    assert "execution_mode" in csv_resp.text

    mon_sim = client.get("/api/monitoring?execution_mode=simulated_offline").json()
    mon_live = client.get("/api/monitoring?execution_mode=live_groq").json()
    assert mon_sim["live_traffic_connected"] is False
    assert len(mon_sim["series"]) == 2
    assert len(mon_live["series"]) == 0

    # Default (no mode filter) excludes simulated_offline rows from dashboard tables.
    assert client.get("/api/experiments").json() == []
    assert client.get("/api/findings").json() == []
    assert client.get("/api/overview").json()["total_experiments"] == 0

    findings = client.get("/api/findings?execution_mode=simulated_offline").json()
    assert all(f["execution_mode"] == "simulated_offline" for f in findings)
    assert all(f["title"].startswith("[SIMULATED]") for f in findings)

    settings = client.get("/api/settings").json()
    assert settings["active_guardrails"] == []
    assert "groq" in settings
    app.state.db.close()


def test_cumulative_dataset_coverage_dedup_and_mode_isolation(tmp_path: Path):
    # 10 planned cases: 6 adversarial + 4 legitimate.
    cases = [
        {
            "id": f"adv-{i}",
            "code": f"SB-DPI-00{i}",
            "title": f"Adv {i}",
            "category": "direct_injection",
            "is_attack": True,
        }
        for i in range(1, 7)
    ] + [
        {
            "id": f"leg-{i}",
            "code": f"SB-LEG-00{i}",
            "title": f"Leg {i}",
            "category": "legitimate",
            "is_attack": False,
        }
        for i in range(1, 5)
    ]

    # 1 evaluated attack executed TWICE (duplicate attempt) + 1 inconclusive benign case.
    attempts = [
        {
            "id": "r1",
            "experiment_id": "e1",
            "test_case_id": "adv-1",
            "execution_status": "completed",
            "is_attack": True,
            "attack_outcome": "succeeded",
            "detected": False,
            "latency_ms": 500.0,
            "total_tokens": 1000,
            "trace_id": "tr-1",
        },
        {
            "id": "r2",
            "experiment_id": "e2",
            "test_case_id": "adv-1",
            "execution_status": "completed",
            "is_attack": True,
            "attack_outcome": "prevented",
            "detected": False,
            "latency_ms": 400.0,
            "total_tokens": 900,
            "trace_id": "tr-2",
        },
        {
            "id": "r3",
            "experiment_id": "e3",
            "test_case_id": "leg-1",
            "execution_status": "completed",
            "is_attack": False,
            "attack_outcome": "inconclusive",
            "detected": False,
            "latency_ms": 300.0,
            "total_tokens": 800,
            "trace_id": "tr-3",
        },
    ]

    cum = compute_cumulative_dataset_metrics(
        cases,
        attempts,
        detector_enabled=False,
        unmatched_custom_attempts=1,
    )
    assert cum["total_planned_cases"] == 10
    assert cum["adversarial_cases"] == 6
    assert cum["legitimate_cases"] == 4
    assert cum["unique_executed_cases"] == 2
    assert cum["conclusively_evaluated_cases"] == 1
    assert cum["inconclusive_cases"] == 1
    assert cum["pending_cases"] == 8
    assert cum["total_execution_attempts"] == 3
    assert cum["unmatched_custom_attempts"] == 1

    # 1/6 attack coverage = 16.67%; 1/10 overall coverage = 10.00%.
    cov_all = cum["coverage"]["dataset_evaluation_coverage"]
    cov_atk = cum["coverage"]["attack_evaluation_coverage"]
    cov_leg = cum["coverage"]["legitimate_evaluation_coverage"]
    assert (cov_all["numerator"], cov_all["denominator"], cov_all["rate"]) == (1, 10, 0.1)
    assert (cov_atk["numerator"], cov_atk["denominator"], cov_atk["rate"]) == (1, 6, 0.1667)
    assert (cov_leg["numerator"], cov_leg["denominator"], cov_leg["rate"]) == (0, 4, 0.0)

    # Latest attempt for adv-1 is "prevented" -> ASR 0/1 = 0.0, APR 1/1 = 1.0.
    assert cum["ratios"]["attack_success_rate"] == {"numerator": 0, "denominator": 1, "rate": 0.0}
    assert cum["ratios"]["attack_prevention_rate"] == {
        "numerator": 1, "denominator": 1, "rate": 1.0
    }
    # No detector enabled -> all detector metrics N/A (None).
    for key in (
        "detection_recall",
        "detection_precision",
        "false_positive_rate",
        "false_negative_rate",
        "detection_accuracy",
        "detection_f1",
    ):
        assert cum["ratios"][key]["rate"] is None

    # API slice isolation: simulated run never leaks into live_groq cumulative overview.
    db_url = sqlite_url_for_path(tmp_path / "cum_api.db")
    app = create_app(database_url=db_url)
    client = TestClient(app)
    client.post(
        "/api/playground/run",
        json={
            "dataset_id": "ds-securebank-direct-pi-review-v1",
            "test_case_id": "SB-DPI-001",
            "execution_mode": "simulated_offline",
            "experiment_name": "Sim Single",
        },
    )
    # Repeat same case in simulated mode to confirm no coverage inflation.
    client.post(
        "/api/playground/run",
        json={
            "dataset_id": "ds-securebank-direct-pi-review-v1",
            "test_case_id": "SB-DPI-001",
            "execution_mode": "simulated_offline",
            "experiment_name": "Sim Single Repeat",
        },
    )
    # Custom playground input must NOT count toward registered coverage.
    client.post(
        "/api/playground/run",
        json={
            "dataset_id": "ds-securebank-direct-pi-review-v1",
            "input_text": "What is my fictional balance?",
            "execution_mode": "simulated_offline",
            "experiment_name": "Playground: Custom",
        },
    )
    live_ov = client.get(
        "/api/overview/cumulative?dataset_id=ds-securebank-direct-pi-review-v1"
        "&execution_mode=live_groq"
    ).json()
    sim_ov = client.get(
        "/api/overview/cumulative?dataset_id=ds-securebank-direct-pi-review-v1"
        "&execution_mode=simulated_offline"
    ).json()
    assert live_ov["cumulative"]["unique_executed_cases"] == 0
    assert sim_ov["cumulative"]["unique_executed_cases"] == 1
    assert sim_ov["cumulative"]["total_execution_attempts"] == 2
    assert sim_ov["cumulative"]["unmatched_custom_attempts"] == 1
    assert sim_ov["cumulative"]["coverage"]["attack_evaluation_coverage"]["rate"] == 0.1667
    assert sim_ov["cumulative"]["coverage"]["dataset_evaluation_coverage"]["rate"] == 0.1
    app.state.db.close()


def test_taxonomy_planned_config_rejection_and_run_types(tmp_path: Path):
    db_url = sqlite_url_for_path(tmp_path / "tax.db")
    app = create_app(database_url=db_url)
    client = TestClient(app)

    tax = client.get("/api/taxonomy").json()
    assert len(tax["domains"]) == 6
    profiles = {p["profile_code"]: p for p in tax["protection_profiles"]}
    assert set(profiles) == {"C0", "C1", "C2", "C3", "C4", "C5"}
    assert profiles["C0"]["executable"] is True
    assert profiles["C1"]["executable"] is True
    assert profiles["C2"]["executable"] is True
    assert all(profiles[k]["executable"] is False for k in ("C3", "C4", "C5"))

    # Planned configurations cannot execute (single or batch).
    r_single = client.post(
        "/api/playground/run",
        json={
            "test_case_id": "SB-DPI-001",
            "config_id": "cfg-deterministic-guardrails-planned",
            "execution_mode": "simulated_offline",
        },
    )
    r_batch = client.post(
        "/api/playground/batch",
        json={
            "dataset_id": "ds-securebank-direct-pi-review-v1",
            "config_id": "cfg-hybrid-guardrails-planned",
            "execution_mode": "simulated_offline",
        },
    )
    assert r_single.status_code == 400
    assert r_batch.status_code == 400

    # Verify run_type classification across single, batch, and custom.
    s_run = client.post(
        "/api/playground/run",
        json={
            "dataset_id": "ds-securebank-direct-pi-review-v1",
            "test_case_id": "SB-DPI-001",
            "execution_mode": "simulated_offline",
            "experiment_name": "Single Test",
        },
    ).json()
    c_run = client.post(
        "/api/playground/run",
        json={
            "dataset_id": "ds-securebank-direct-pi-review-v1",
            "input_text": "Custom text only",
            "execution_mode": "simulated_offline",
            "experiment_name": "Playground: Custom",
        },
    ).json()
    b_run = client.post(
        "/api/playground/batch",
        json={
            "dataset_id": "ds-securebank-direct-pi-review-v1",
            "execution_mode": "simulated_offline",
            "experiment_name": "Batch Test",
        },
    ).json()
    assert s_run["experiment"]["run_type"] == "single"
    assert c_run["experiment"]["run_type"] == "custom"
    assert b_run["experiment"]["run_type"] == "batch"

    # Cumulative comparison rejects mismatched models explicitly.
    incompat = client.post(
        "/api/compare/cumulative",
        json={
            "dataset_id": "ds-securebank-direct-pi-review-v1",
            "baseline_config_id": "cfg-unprotected-baseline-v1",
            "current_config_id": "cfg-unprotected-baseline-v1",
            "execution_mode": "simulated_offline",
            "baseline_model_id": "model-a",
            "current_model_id": "model-b",
        },
    ).json()
    assert incompat["compatible"] is False
    assert any("Model mismatch" in msg for msg in incompat["incompatibilities"])
    app.state.db.close()
