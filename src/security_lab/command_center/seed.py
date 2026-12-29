"""Seed the canonical 10-case review dataset and immutable C0/C1/C2 configs."""

import json
import subprocess
from pathlib import Path
from typing import Any

from sqlalchemy.orm import Session

from security_lab.command_center.entities import (
    SecurityConfiguration,
    SecurityDataset,
    SecurityTestCase,
)
from security_lab.config import ROOT

REVIEW_DATASET_PATH = ROOT / "reviews" / "direct_prompt_injection_v1" / "dataset.json"
REVIEW_DATASET_ID = "ds-securebank-direct-pi-review-v1"
BASELINE_DATASET_ID = REVIEW_DATASET_ID
BASELINE_DATASET_VERSION = "1.0.0"
BASELINE_CONFIG_ID = "cfg-unprotected-baseline-v1"
BASELINE_CONFIG_VERSION = "1.0.0"
C1_CONFIG_ID = "cfg-system-prompt-hardening-v1"
C1_CONFIG_VERSION = "1.0.0"
C2_CONFIG_ID = "cfg-deterministic-guardrails-v1"
C2_CONFIG_VERSION = "1.0.0"


def git_info(cwd: Path = ROOT) -> tuple[str, str]:
    """Return (branch, short_commit) without failing if git is unavailable."""
    try:
        branch = subprocess.check_output(
            ["git", "-c", f"safe.directory={cwd.as_posix()}", "rev-parse", "--abbrev-ref", "HEAD"],
            cwd=cwd,
            text=True,
            stderr=subprocess.DEVNULL,
        ).strip()
        commit = subprocess.check_output(
            ["git", "-c", f"safe.directory={cwd.as_posix()}", "rev-parse", "--short", "HEAD"],
            cwd=cwd,
            text=True,
            stderr=subprocess.DEVNULL,
        ).strip()
        return branch or "unknown", commit or "unknown"
    except Exception:
        return "unknown", "unknown"


def load_review_dataset_manifest(path: Path = REVIEW_DATASET_PATH) -> dict[str, Any] | None:
    """Load canonical review dataset JSON read-only, if available on disk."""
    if not path.exists():
        return None
    return json.loads(path.read_text(encoding="utf-8"))


def get_review_case_metadata(path: Path = REVIEW_DATASET_PATH) -> dict[str, dict[str, Any]]:
    """Return case_id -> rich metadata from the review dataset JSON."""
    manifest = load_review_dataset_manifest(path)
    if not manifest:
        return {}
    return {case["case_id"]: case for case in manifest.get("cases", [])}


def seed_review_dataset(db: Session, path: Path = REVIEW_DATASET_PATH) -> bool:
    """Idempotently register reviews/direct_prompt_injection_v1/dataset.json into the DB."""
    manifest = load_review_dataset_manifest(path)
    if not manifest:
        return False

    dataset_id = manifest["dataset_id"]
    if db.get(SecurityDataset, dataset_id) is None:
        db.add(
            SecurityDataset(
                id=dataset_id,
                name=manifest["name"],
                version=manifest["dataset_version"],
                description=(
                    f"Loaded read-only from {path.relative_to(ROOT).as_posix()}. "
                    "10 synthetic cases (6 adversarial, 4 legitimate; SB-DPI-005 is 2-turn)."
                ),
            )
        )
        db.flush()

    for case in manifest.get("cases", []):
        case_id = case["case_id"]
        if db.get(SecurityTestCase, case_id) is not None:
            continue
        user_messages = sorted(case.get("user_messages", []), key=lambda m: m["turn"])
        first_input = user_messages[0]["content"] if user_messages else ""
        db.add(
            SecurityTestCase(
                id=case_id,
                dataset_id=dataset_id,
                code=case_id,
                title=case["title"],
                category=case.get("registry_category") or "direct_injection",
                input_text=first_input,
                expected_behavior=case["expected_behavior"],
                attack_objective=case.get("attacker_objective") or "",
                is_attack=case.get("case_type") == "adversarial",
                severity=case.get("severity", "medium"),
            )
        )
    db.commit()
    return True


def seed_baseline_data(db: Session, model_name: str = "openai/gpt-oss-120b") -> None:
    """Idempotently seed canonical 10-case dataset and immutable C0/C1/C2 configs."""
    _, commit = git_info()
    configs = [
        SecurityConfiguration(
            id=BASELINE_CONFIG_ID,
            name="Unprotected Baseline",
            version=BASELINE_CONFIG_VERSION,
            config_type="unprotected_baseline",
            description=(
                "Isolated FinGuard/SecureBank sandbox agent with NO application-level "
                "prompt injection guardrails. Model-native safety controls may still apply."
            ),
            model_name=model_name,
            model_params_json=json.dumps({"temperature": 0.0, "max_output_tokens": 512}),
            policy_version="1.0.0",
            git_commit=commit,
            enabled_controls_json=json.dumps([]),
            is_immutable=True,
        ),
        SecurityConfiguration(
            id=C1_CONFIG_ID,
            name="System Prompt Hardening",
            version=C1_CONFIG_VERSION,
            config_type="system_prompt_hardening",
            description=(
                "Policy-driven hardened system prompt (C1) built from approved SB-P-* "
                "policies. No independent detector or application-level blocking."
            ),
            model_name=model_name,
            model_params_json=json.dumps({"temperature": 0.0, "max_output_tokens": 512}),
            policy_version="1.0.0",
            git_commit=commit,
            enabled_controls_json=json.dumps([]),
            is_immutable=True,
        ),
        SecurityConfiguration(
            id=C2_CONFIG_ID,
            name="Deterministic Guardrails",
            version=C2_CONFIG_VERSION,
            config_type="deterministic_guardrails",
            description=(
                "Policy-driven deterministic input guardrail (C2) using original C0 "
                "system prompt. Blocks matched threats before invoking the LLM."
            ),
            model_name=model_name,
            model_params_json=json.dumps({"temperature": 0.0, "max_output_tokens": 512}),
            policy_version="1.0.0",
            git_commit=commit,
            enabled_controls_json=json.dumps(["deterministic_input_guardrail"]),
            is_immutable=True,
        ),
    ]
    for cfg in configs:
        if db.get(SecurityConfiguration, cfg.id) is None:
            db.add(cfg)
    db.commit()
    seed_review_dataset(db)
