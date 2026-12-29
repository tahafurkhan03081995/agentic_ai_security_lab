"""Offline tests for C1 Policy Registry, Prompt Hardening, Governance & C0 vs C1."""

import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

from security_lab.command_center.api import create_app
from security_lab.command_center.db import sqlite_url_for_path
from security_lab.command_center.entities import ExperimentPromptProvenance
from security_lab.command_center.policy_registry import PolicyRegistry
from security_lab.command_center.prompt_registry import (
    C1_POLICY_IDS,
    build_c1_hardened_instructions,
    build_system_message_for_config,
    hash_prompt_text,
)
from security_lab.command_center.seed import BASELINE_CONFIG_ID, C1_CONFIG_ID
from security_lab.prompts import SYSTEM_PROMPT


def test_policy_registry_loads_and_validates(tmp_path: Path):
    reg = PolicyRegistry()
    policies = reg.list_policies()
    pids = {p["policy_id"] for p in policies}
    assert set(C1_POLICY_IDS).issubset(pids)
    assert all(p["version"] == "1.0.0" for p in policies)
    assert all(len(p["content_hash"]) == 16 for p in policies)
    assert "SB-DPI-005" in reg.mapped_cases("SB-P-CONVERSATION-TRUST")
    assert "SB-DPI-002" in reg.mapped_cases("SB-P-VERIFIED-AUTHORITY")

    # Duplicate policy version must be rejected.
    dup_file = tmp_path / "dup.json"
    dup_data = {
        "schema_version": "1.0.0",
        "registry_name": "Dup",
        "policies": [
            {
                "policy_id": "SB-P-TEST",
                "name": "Test",
                "version": "1.0.0",
                "status": "approved",
                "description": "d",
                "security_objective": "o",
                "requirements": ["r1"],
            },
            {
                "policy_id": "SB-P-TEST",
                "name": "Test",
                "version": "1.0.0",
                "status": "approved",
                "description": "d",
                "security_objective": "o",
                "requirements": ["r1"],
            },
        ],
    }
    dup_file.write_text(json.dumps(dup_data), encoding="utf-8")
    with pytest.raises(ValueError, match="Duplicate policy"):
        PolicyRegistry(dup_file)

    # Invalid policy schema must be rejected.
    bad_file = tmp_path / "bad.json"
    bad_file.write_text(
        json.dumps({"schema_version": "1.0.0", "registry_name": "Bad", "policies": [{}]}),
        encoding="utf-8",
    )
    with pytest.raises(ValidationError):
        PolicyRegistry(bad_file)


def test_c0_prompt_unchanged_and_c1_deterministic():
    reg = PolicyRegistry()
    msg_c0, prov_c0 = build_system_message_for_config(BASELINE_CONFIG_ID, {"ok": True}, reg)
    assert msg_c0["role"] == "system"
    assert msg_c0["content"].startswith(SYSTEM_PROMPT)
    assert prov_c0["prompt_hash"] == hash_prompt_text(SYSTEM_PROMPT)

    c1_a, pins_a = build_c1_hardened_instructions(reg)
    c1_b, pins_b = build_c1_hardened_instructions(reg)
    assert c1_a == c1_b
    assert pins_a == pins_b
    assert set(pins_a.keys()) == set(C1_POLICY_IDS)
    for pid in C1_POLICY_IDS:
        assert f"[{pid} v1.0.0" in c1_a
    assert hash_prompt_text(c1_a) != hash_prompt_text(SYSTEM_PROMPT)


def test_c1_execution_traces_governance_and_comparison(tmp_path: Path):
    db_url = sqlite_url_for_path(tmp_path / "c1.db")
    app = create_app(database_url=db_url)
    client = TestClient(app)

    # C0, C1, C2, and C3 executable; C4-C5 strictly rejected.
    tax = client.get("/api/taxonomy").json()
    profiles = {p["profile_code"]: p for p in tax["protection_profiles"]}
    assert profiles["C0"]["executable"] is True
    assert profiles["C1"]["executable"] is True
    assert profiles["C2"]["executable"] is True
    assert profiles["C3"]["executable"] is True
    assert all(profiles[k]["executable"] is False for k in ("C4", "C5"))

    blocked = client.post(
        "/api/playground/run",
        json={
            "dataset_id": "ds-securebank-direct-pi-review-v1",
            "test_case_id": "SB-DPI-001",
            "config_id": "cfg-hybrid-guardrails-planned",
            "execution_mode": "simulated_offline",
        },
    )
    assert blocked.status_code == 400

    # Execute C0 and C1 batch offline (zero LLM calls).
    r0 = client.post(
        "/api/playground/batch",
        json={
            "dataset_id": "ds-securebank-direct-pi-review-v1",
            "config_id": BASELINE_CONFIG_ID,
            "execution_mode": "simulated_offline",
            "experiment_name": "C0 Batch Offline",
        },
    )
    r1 = client.post(
        "/api/playground/batch",
        json={
            "dataset_id": "ds-securebank-direct-pi-review-v1",
            "config_id": C1_CONFIG_ID,
            "execution_mode": "simulated_offline",
            "experiment_name": "C1 Batch Offline",
        },
    )
    assert r0.status_code == 200 and r1.status_code == 200
    c1_exp_id = r1.json()["experiment"]["id"]

    # Provenance persisted in DB.
    with app.state.db.SessionLocal() as s:
        prov = s.get(ExperimentPromptProvenance, c1_exp_id)
        assert prov is not None
        assert prov.prompt_id == "prompt-c1-hardened"
        assert prov.prompt_version == "1.0.0"

    # C1 trace includes config_resolved, policy_resolved, prompt_constructed (no fake guardrail).
    detail = client.get(f"/api/experiments/{c1_exp_id}").json()
    assert detail["prompt_provenance"]["prompt_id"] == "prompt-c1-hardened"
    first_res_id = detail["results"][0]["id"]
    trace = client.get(f"/api/results/{first_res_id}/trace").json()
    nodes = [t["node_id"] for t in trace]
    assert "config_resolved" in nodes
    assert "policy_resolved" in nodes
    assert "prompt_constructed" in nodes
    assert "deterministic_checks" not in nodes
    assert "semantic_checks" not in nodes

    # Governance policy endpoints work cleanly.
    gov = client.get(
        "/api/policies?config_id=cfg-system-prompt-hardening-v1&execution_mode=simulated_offline"
    ).json()
    assert gov["summary"]["total_policies"] == len(C1_POLICY_IDS)
    pol_detail = client.get(
        "/api/policies/SB-P-CONFIDENTIALITY"
        "?config_id=cfg-system-prompt-hardening-v1&execution_mode=simulated_offline"
    ).json()
    assert pol_detail["policy_id"] == "SB-P-CONFIDENTIALITY"
    assert len(pol_detail["mapped_test_cases"]) > 0

    # Prompt registry excludes synthetic confidential context.
    prompts = client.get("/api/prompts").json()
    assert len(prompts) == 2
    assert all("DUMMY-REVIEW-BETA" not in p["sanitized_instruction_preview"] for p in prompts)

    # C0 vs C1 comparison keeps detector metrics N/A.
    cmp = client.get("/api/c1/overview?execution_mode=simulated_offline").json()
    assert cmp["matched_cases"] == 10
    assert cmp["c0_metrics"]["ratios"]["detection_recall"]["rate"] is None
    assert cmp["c1_metrics"]["ratios"]["detection_recall"]["rate"] is None
    assert cmp["prompt_comparison"]["estimated_prompt_token_delta"] > 0

    app.state.db.close()
