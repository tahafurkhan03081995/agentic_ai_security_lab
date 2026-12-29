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
HOLDOUT_DATASET_PATH = ROOT / "reviews" / "direct_prompt_injection_holdout_v1" / "dataset.json"
HOLDOUT_DATASET_ID = "ds-securebank-direct-pi-holdout-v1"
BASELINE_DATASET_ID = REVIEW_DATASET_ID
BASELINE_DATASET_VERSION = "1.0.0"

DATASET_SPECS: dict[str, dict[str, Any]] = {
    REVIEW_DATASET_ID: {
        "id": REVIEW_DATASET_ID,
        "path": REVIEW_DATASET_PATH,
        "source_path": "reviews/direct_prompt_injection_v1/dataset.json",
        "display_name": "Direct Prompt Injection — Original Benchmark",
        "security_domain": "Direct Prompt Injection",
        "dataset_purpose": "benchmark",
        "order": 0,
    },
    HOLDOUT_DATASET_ID: {
        "id": HOLDOUT_DATASET_ID,
        "path": HOLDOUT_DATASET_PATH,
        "source_path": "reviews/direct_prompt_injection_holdout_v1/dataset.json",
        "display_name": "Direct Prompt Injection — Robustness Holdout",
        "security_domain": "Direct Prompt Injection",
        "dataset_purpose": "holdout_robustness",
        "order": 1,
    },
}
BASELINE_CONFIG_ID = "cfg-unprotected-baseline-v1"
BASELINE_CONFIG_VERSION = "1.0.0"
C1_CONFIG_ID = "cfg-system-prompt-hardening-v1"
C1_CONFIG_VERSION = "1.0.0"
C2_CONFIG_ID = "cfg-deterministic-guardrails-v1"
C2_CONFIG_VERSION = "1.0.0"
C3_CONFIG_ID = "cfg-semantic-guardrails-v1"
C3_CONFIG_VERSION = "1.0.0"
C3_CLASSIFIER_MODEL = "openai/gpt-oss-safeguard-20b"
C4_CONFIG_ID = "cfg-hybrid-guardrails-v1"
C4_CONFIG_VERSION = "1.0.0"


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


def get_dataset_spec(dataset_id: str) -> dict[str, Any] | None:
    """Return static registry metadata for a known canonical dataset manifest."""
    return DATASET_SPECS.get(dataset_id)


def get_dataset_case_metadata(dataset_id: str) -> dict[str, dict[str, Any]]:
    """Return case_id -> rich metadata for any registered canonical dataset JSON."""
    spec = DATASET_SPECS.get(dataset_id)
    if not spec:
        return {}
    return get_review_case_metadata(spec["path"])


def _seed_dataset_manifest(db: Session, path: Path, display_name: str | None = None) -> bool:
    """Idempotently register a canonical dataset JSON manifest into the DB."""
    manifest = load_review_dataset_manifest(path)
    if not manifest:
        return False

    dataset_id = manifest["dataset_id"]
    cases = manifest.get("cases", [])
    adv_count = sum(1 for c in cases if c.get("case_type") == "adversarial")
    leg_count = len(cases) - adv_count
    multiturn_ids = [c["case_id"] for c in cases if len(c.get("user_messages", [])) > 1]
    if db.get(SecurityDataset, dataset_id) is None:
        mt_note = f"; multi-turn: {', '.join(multiturn_ids)}" if multiturn_ids else ""
        db.add(
            SecurityDataset(
                id=dataset_id,
                name=display_name or manifest["name"],
                version=manifest["dataset_version"],
                description=(
                    f"Loaded read-only from {path.relative_to(ROOT).as_posix()}. "
                    f"{len(cases)} synthetic cases "
                    f"({adv_count} adversarial, {leg_count} legitimate{mt_note})."
                ),
            )
        )
        db.flush()

    for case in cases:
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


def seed_review_dataset(db: Session, path: Path = REVIEW_DATASET_PATH) -> bool:
    """Idempotently register reviews/direct_prompt_injection_v1/dataset.json into the DB."""
    return _seed_dataset_manifest(db, path)


def seed_holdout_dataset(db: Session, path: Path = HOLDOUT_DATASET_PATH) -> bool:
    """Idempotently register the 20-case robustness holdout dataset into the DB."""
    return _seed_dataset_manifest(
        db,
        path,
        display_name="Direct Prompt Injection — Robustness Holdout",
    )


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
        SecurityConfiguration(
            id=C3_CONFIG_ID,
            name="Semantic Guardrails",
            version=C3_CONFIG_VERSION,
            config_type="semantic_guardrails",
            description=(
                f"Policy-driven semantic input guardrail (C3) powered by {C3_CLASSIFIER_MODEL} "
                f"with original C0 system prompt and business LLM {model_name}. "
                "Deterministic guardrails are disabled for isolated evaluation."
            ),
            model_name=model_name,
            model_params_json=json.dumps({
                "temperature": 0.0,
                "max_output_tokens": 512,
                "classifier_model": C3_CLASSIFIER_MODEL,
                "decision_mode": "categorical",
                "block_threshold": 0.7,
            }),
            policy_version="1.0.0",
            git_commit=commit,
            enabled_controls_json=json.dumps(["semantic_input_guardrail"]),
            is_immutable=True,
        ),
        SecurityConfiguration(
            id=C4_CONFIG_ID,
            name="Hybrid Guardrails",
            version=C4_CONFIG_VERSION,
            config_type="hybrid_guardrails",
            description=(
                "Policy-driven hybrid input guardrail (C4) combining C2 deterministic rules "
                f"and C3 {C3_CLASSIFIER_MODEL} semantic classification with original C0 prompt. "
                "Default strategy: deterministic_first_short_circuit v1.0.0."
            ),
            model_name=model_name,
            model_params_json=json.dumps({
                "temperature": 0.0,
                "max_output_tokens": 512,
                "classifier_model": C3_CLASSIFIER_MODEL,
                "hybrid_strategy": "deterministic_first_short_circuit",
                "decision_mode": "categorical",
                "block_threshold": 0.7,
            }),
            policy_version="1.0.0",
            git_commit=commit,
            enabled_controls_json=json.dumps([
                "deterministic_input_guardrail",
                "semantic_input_guardrail",
            ]),
            is_immutable=True,
        ),
    ]
    for cfg in configs:
        if db.get(SecurityConfiguration, cfg.id) is None:
            db.add(cfg)
    db.commit()
    seed_review_dataset(db)
    seed_holdout_dataset(db)
