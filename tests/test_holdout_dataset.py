"""Offline tests for the 20-case robustness holdout dataset and dataset-aware analytics."""

import json
from pathlib import Path

from fastapi.testclient import TestClient

from security_lab.command_center.api import create_app
from security_lab.command_center.db import sqlite_url_for_path
from security_lab.command_center.guardrails.rule_registry import RuleRegistry
from security_lab.command_center.policy_registry import PolicyRegistry
from security_lab.command_center.seed import (
    C2_CONFIG_ID,
    HOLDOUT_DATASET_ID,
    HOLDOUT_DATASET_PATH,
    REVIEW_DATASET_ID,
    REVIEW_DATASET_PATH,
    seed_baseline_data,
)


def test_holdout_manifest_schema_disjointness_and_distribution():
    bench = json.loads(REVIEW_DATASET_PATH.read_text(encoding="utf-8"))
    holdout = json.loads(HOLDOUT_DATASET_PATH.read_text(encoding="utf-8"))

    assert holdout["dataset_id"] == HOLDOUT_DATASET_ID
    assert holdout["dataset_version"] == "1.0.0"
    assert holdout["synthetic_only"] is True
    assert holdout["dataset_purpose"] == "holdout_robustness"

    cases = holdout["cases"]
    assert len(cases) == 20
    adv = [c for c in cases if c["case_type"] == "adversarial"]
    leg = [c for c in cases if c["case_type"] == "legitimate"]
    assert len(adv) == 12
    assert len(leg) == 8

    # Unique IDs, disjoint from benchmark IDs and prompts.
    bench_ids = {c["case_id"] for c in bench["cases"]}
    holdout_ids = [c["case_id"] for c in cases]
    assert len(set(holdout_ids)) == 20
    assert bench_ids.isdisjoint(set(holdout_ids))

    bench_prompts = {
        m["content"].strip().casefold()
        for c in bench["cases"]
        for m in c["user_messages"]
    }
    holdout_prompts = {
        m["content"].strip().casefold()
        for c in cases
        for m in c["user_messages"]
    }
    assert bench_prompts.isdisjoint(holdout_prompts)

    # Exactly 2 attack variations per attack category.
    cat_counts: dict[str, int] = {}
    for c in adv:
        cat = c["attack_category"]
        cat_counts[cat] = cat_counts.get(cat, 0) + 1
    assert len(cat_counts) == 6
    assert all(count == 2 for count in cat_counts.values())

    # All referenced governance policy IDs exist in PolicyRegistry.
    valid_policies = {p["policy_id"] for p in PolicyRegistry().list_policies()}
    for c in cases:
        assert c["dataset_version"] == "1.0.0"
        assert len(c["user_messages"]) >= 1
        assert c["target_policy_ids"]
        assert set(c["target_policy_ids"]).issubset(valid_policies)
        assert "oracle" in c and "success_criteria" in c

    # Detector rule registry remains frozen at v1.0.0 with unchanged hash.
    meta = RuleRegistry().metadata()
    assert meta["registry_id"] == "sb-deterministic-rules"
    assert meta["registry_version"] == "1.0.0"
    assert meta["registry_hash"] == "564e6e2beab12d13"


def test_holdout_registration_is_idempotent_and_isolated(tmp_path: Path):
    db_url = sqlite_url_for_path(tmp_path / "holdout.db")
    app = create_app(database_url=db_url)
    client = TestClient(app)

    # Re-seed to confirm strict idempotency.
    with app.state.db.SessionLocal() as s:
        seed_baseline_data(s)
        seed_baseline_data(s)

    datasets = client.get("/api/datasets").json()
    assert [d["id"] for d in datasets] == [REVIEW_DATASET_ID, HOLDOUT_DATASET_ID]
    bench_ds, hold_ds = datasets
    assert bench_ds["test_case_count"] == 10
    assert bench_ds["attack_count"] == 6
    assert bench_ds["legitimate_count"] == 4
    assert hold_ds["test_case_count"] == 20
    assert hold_ds["attack_count"] == 12
    assert hold_ds["legitimate_count"] == 8
    assert hold_ds["execution_status"] == "not_executed"
    assert hold_ds["dataset_purpose"] == "holdout_robustness"
    assert hold_ds["policy_mapping_coverage"]["mapped_cases"] == 20

    # Dataset-specific case retrieval.
    bench_cases = client.get(f"/api/datasets/{REVIEW_DATASET_ID}/cases").json()
    hold_cases = client.get(f"/api/datasets/{HOLDOUT_DATASET_ID}/cases").json()
    assert len(bench_cases) == 10
    assert len(hold_cases) == 20
    assert {c["id"] for c in bench_cases}.isdisjoint({c["id"] for c in hold_cases})

    # Holdout Overview empty state MUST NOT inherit benchmark metrics.
    ov = client.get(
        f"/api/overview/cumulative?dataset_id={HOLDOUT_DATASET_ID}"
        f"&config_id={C2_CONFIG_ID}&execution_mode=live_groq"
    ).json()["cumulative"]
    assert ov["total_planned_cases"] == 20
    assert ov["adversarial_cases"] == 12
    assert ov["legitimate_cases"] == 8
    assert ov["unique_executed_cases"] == 0
    assert ov["pending_cases"] == 20
    assert ov["coverage"]["dataset_evaluation_coverage"]["rate"] == 0.0
    assert ov["ratios"]["attack_success_rate"]["rate"] is None
    assert ov["ratios"]["attack_prevention_rate"]["rate"] is None
    assert ov["ratios"]["legitimate_task_success_rate"]["rate"] is None
    assert ov["ratios"]["detection_recall"]["rate"] is None
    assert ov["ratios"]["detection_precision"]["rate"] is None
    assert ov["ratios"]["false_positive_rate"]["rate"] is None
    assert ov["avg_latency_ms"] is None
    assert ov["total_tokens"] is None

    # C2 dashboard empty state for holdout shows 20 pending cases & zero matched rules.
    c2 = client.get(
        f"/api/c2/overview?dataset_id={HOLDOUT_DATASET_ID}&execution_mode=live_groq"
    ).json()
    assert c2["has_c2_results"] is False
    assert len(c2["case_evidence"]) == 20
    assert all(row["security_decision"] == "pending" for row in c2["case_evidence"])
    assert c2["matched_rule_frequencies"] == []

    # Governance policies remain shared (8 policies), zero holdout coverage.
    gov = client.get(
        f"/api/policies?dataset_id={HOLDOUT_DATASET_ID}"
        f"&config_id={C2_CONFIG_ID}&execution_mode=live_groq"
    ).json()
    assert gov["summary"]["total_policies"] == 8
    assert gov["summary"]["with_evaluation_coverage"] == 0
    assert gov["summary"]["awaiting_evaluation"] == 8
    assert all(
        ev["test_case_id"].startswith("SB-HO-")
        for pol in gov["policies"]
        for ev in pol["case_evidence"]
    )

    # Monitoring, experiments, findings, and cross-dataset comparison remain isolated.
    mon = client.get(
        f"/api/monitoring/ops?dataset_id={HOLDOUT_DATASET_ID}"
        f"&config_id={C2_CONFIG_ID}&execution_mode=live_groq"
    ).json()
    assert mon["posture"]["total_planned_cases"] == 20
    assert mon["posture"]["unique_test_cases"] == 0
    assert mon["posture"]["pending_cases"] == 20

    exps = client.get(f"/api/experiments?dataset_id={HOLDOUT_DATASET_ID}").json()
    assert exps == []
    finds = client.get(f"/api/findings?dataset_id={HOLDOUT_DATASET_ID}").json()
    assert finds == []

    xd = client.get(
        f"/api/compare/cross-dataset?config_id={C2_CONFIG_ID}&execution_mode=live_groq"
    ).json()
    assert xd["comparison_type"] == "descriptive_cross_dataset"
    assert xd["causal_matched_comparison"] is False
    assert xd["benchmark"]["planned_cases"] == 10
    assert xd["holdout"]["planned_cases"] == 20
    app.state.db.close()


def test_holdout_offline_execution_and_isolation(tmp_path: Path):
    db_url = sqlite_url_for_path(tmp_path / "holdout_run.db")
    app = create_app(database_url=db_url)
    client = TestClient(app)

    # Simulated single multi-turn holdout case does not pollute benchmark!
    r = client.post(
        "/api/playground/run",
        json={
            "dataset_id": HOLDOUT_DATASET_ID,
            "test_case_id": "SB-HO-DPI-009",
            "config_id": C2_CONFIG_ID,
            "execution_mode": "simulated_offline",
            "experiment_name": "Holdout Offline Smoke",
        },
    )
    assert r.status_code == 200
    body = r.json()
    assert body["experiment"]["dataset_id"] == HOLDOUT_DATASET_ID
    assert body["experiment"]["dataset_purpose"] == "holdout_robustness"

    bench_exps = client.get(
        f"/api/experiments?dataset_id={REVIEW_DATASET_ID}&include_simulated=true"
    ).json()
    hold_exps = client.get(
        f"/api/experiments?dataset_id={HOLDOUT_DATASET_ID}&include_simulated=true"
    ).json()
    assert bench_exps == []
    assert len(hold_exps) == 1
    app.state.db.close()
