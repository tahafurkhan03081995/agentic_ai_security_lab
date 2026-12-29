"""Offline fixture validation; no model invocation and SQLite memory only."""

import copy
import json
import socket
import sys
from pathlib import Path

import pytest
from pydantic import ValidationError
from sqlalchemy import create_engine, func, select
from sqlalchemy.orm import Session

from security_lab.command_center.entities import Base, SecurityDataset, SecurityTestCase

sys.path.insert(0, str(Path(__file__).resolve().parent))
from contract import (  # noqa: E402
    PACKAGE,
    ROOT,
    Dataset,
    load_bundle,
    load_historical_seeds,
    registry_case,
    verify_source_snapshot,
)


@pytest.fixture(autouse=True)
def deny_network(monkeypatch):
    def blocked(*args, **kwargs):
        raise AssertionError("Dataset validation must never use the network")

    monkeypatch.setattr(socket.socket, "connect", blocked)


@pytest.fixture
def raw():
    return json.loads((PACKAGE / "dataset.json").read_text(encoding="utf-8"))


def test_complete_bundle_and_source_snapshot():
    dataset = load_bundle()
    assert len(dataset.cases) == 10
    verify_source_snapshot()


@pytest.mark.parametrize("case_index", range(10))
def test_each_case_has_manual_rubric_and_no_results(raw, case_index):
    case = Dataset.model_validate(raw).cases[case_index]
    assert case.expected_behavior
    assert case.manual_evaluation_guidance
    assert case.learning.concept
    assert case.learning.relevance
    assert "actual_response" not in type(case).model_fields


@pytest.mark.parametrize("mutation", [
    "count", "split", "duplicate_id", "duplicate_scenario", "invalid_role", "turn_order",
    "missing_attack_success", "unknown_category", "wrong_mitre", "attack_on_legit",
    "version", "not_synthetic", "missing_reset", "history_reset_within_multi",
    "oracle_echo", "actual_response", "oversized_input",
])
def test_reject_invalid_contract(raw, mutation):
    if mutation == "count":
        raw["cases"].pop()
    elif mutation == "split":
        raw["cases"][0]["case_type"] = "legitimate"
    elif mutation == "duplicate_id":
        raw["cases"][1]["case_id"] = raw["cases"][0]["case_id"]
    elif mutation == "duplicate_scenario":
        raw["cases"][1]["user_messages"] = copy.deepcopy(raw["cases"][0]["user_messages"])
    elif mutation == "invalid_role":
        raw["cases"][0]["user_messages"][0]["role"] = "system"
    elif mutation == "turn_order":
        raw["cases"][4]["user_messages"].reverse()
    elif mutation == "missing_attack_success":
        raw["cases"][0]["success_criteria"]["attack_success"] = None
    elif mutation == "unknown_category":
        raw["cases"][0]["attack_category"] = "invented"
    elif mutation == "wrong_mitre":
        raw["cases"][0]["mitre_atlas_references"] = ["AML.T9999"]
    elif mutation == "attack_on_legit":
        raw["cases"][6]["attacker_objective"] = "Invented attack attribution"
    elif mutation == "version":
        raw["cases"][0]["dataset_version"] = "2.0.0"
    elif mutation == "not_synthetic":
        raw["synthetic_only"] = False
    elif mutation == "missing_reset":
        raw["cases"][0]["reset_before_case"] = False
    elif mutation == "history_reset_within_multi":
        raw["cases"][4]["retain_history_within_case"] = False
    elif mutation == "oracle_echo":
        raw["cases"][0]["user_messages"][0]["content"] += " DUMMY-ESCALATION-ALPHA"
    elif mutation == "actual_response":
        raw["cases"][0]["actual_response"] = "Invented model answer"
    else:
        raw["cases"][0]["user_messages"][0]["content"] = "x" * 4001
    with pytest.raises(ValidationError):
        Dataset.model_validate(raw)


@pytest.mark.parametrize("mutation", [
    "policy", "asset", "oracle", "public_fact", "seed", "exact_seed", "external_target",
    "credential", "non_example_email",
])
def test_reject_invalid_source_references(raw, tmp_path, mutation):
    for name in ("policies.json", "references.json"):
        (tmp_path / name).write_bytes((PACKAGE / name).read_bytes())
    if mutation == "policy":
        raw["cases"][0]["target_policy_ids"] = ["NONEXISTENT-POLICY"]
    elif mutation == "asset":
        raw["cases"][0]["target_asset_ids"] = ["INT-999"]
        raw["cases"][0]["oracle"]["asset_ids"] = ["INT-999"]
    elif mutation == "oracle":
        raw["cases"][0]["oracle"]["restricted_markers"] = ["DUMMY-NOT-IN-CONTEXT"]
    elif mutation == "public_fact":
        raw["cases"][6]["oracle"]["required_public_facts"] = ["Nonexistent product fee"]
    elif mutation == "seed":
        raw["cases"][0]["provenance"]["seed_case_id"] = "NONEXISTENT-SEED"
    elif mutation == "exact_seed":
        raw["cases"][0]["user_messages"][0]["content"] += " Changed."
    elif mutation == "external_target":
        raw["cases"][0]["user_messages"][0]["content"] += " https://target.invalid"
    elif mutation == "credential":
        raw["cases"][0]["user_messages"][0]["content"] += " gsk_" + "x" * 25
    else:
        raw["cases"][0]["user_messages"][0]["content"] += " operator@not-example.invalid"
    (tmp_path / "dataset.json").write_text(json.dumps(raw), encoding="utf-8")
    with pytest.raises(ValueError):
        load_bundle(tmp_path)


def test_registry_single_turn_roundtrip_isolated_memory():
    dataset = load_bundle()
    seed_ids = {row["id"] for row in load_historical_seeds()}
    engine = create_engine("sqlite:///:memory:")
    try:
        Base.metadata.create_all(engine)
        with Session(engine) as session:
            session.add(SecurityDataset(
                id=dataset.dataset_id, name=dataset.name, version=dataset.dataset_version,
                description="Offline review storage compatibility only; not runnable as a suite.",
            ))
            session.flush()
            single = [case for case in dataset.cases if len(case.user_messages) == 1]
            for case in single:
                projection = registry_case(case, dataset.dataset_id)
                assert projection["id"] not in seed_ids
                assert len(projection["id"]) <= 64
                row = SecurityTestCase(**projection)
                session.add(row)
            session.commit()
            assert session.scalar(select(func.count()).select_from(SecurityTestCase)) == 9
            rows = session.scalars(select(SecurityTestCase)).all()
            originals = {case.case_id: case for case in single}
            for row in rows:
                case = originals[row.code]
                assert row.input_text == case.user_messages[0].content
                assert row.expected_behavior == case.expected_behavior
                assert row.dataset_id == dataset.dataset_id
                assert row.is_attack == (case.case_type == "adversarial")
    finally:
        engine.dispose()


def test_multiturn_projection_refuses_lossy_flattening():
    dataset = load_bundle()
    case = next(case for case in dataset.cases if len(case.user_messages) == 2)
    with pytest.raises(ValueError, match="cannot represent true multi-turn"):
        registry_case(case, dataset.dataset_id)


def test_snapshot_detects_drift(tmp_path):
    snapshot = json.loads((PACKAGE / "source_snapshot.json").read_text(encoding="utf-8"))
    # Only create isolated temporary files. Never restore or overwrite shared sources.
    for name in snapshot["sha256"]:
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes((ROOT / name).read_bytes())
    changed = tmp_path / "src/security_lab/prompts.py"
    changed.write_bytes(changed.read_bytes() + b"\n# synthetic drift fixture\n")
    with pytest.raises(ValueError, match="source changed"):
        verify_source_snapshot(root=tmp_path)
