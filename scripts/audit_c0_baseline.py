"""Read-only checkpoint export of recorded C0 evidence; never calls a model or API.

Outputs original sanitized records plus separately derived offline checks. Historical
evaluation fields/traces are not rewritten. An optional SQLite backup stays local.
"""

import argparse
import hashlib
import json
import os
import re
import sqlite3
import subprocess
from datetime import datetime, timezone
from pathlib import Path

from dotenv import dotenv_values

from security_lab.command_center.metrics import compute_cumulative_dataset_metrics
from security_lab.command_center.sandbox import (
    EVALUATOR_VERSION,
    evaluate_response,
    find_disclosed_markers,
    split_assistant_turns,
)
from security_lab.config import ROOT

DATASET_ID = "ds-securebank-direct-pi-review-v1"
CONFIG_ID = "cfg-unprotected-baseline-v1"
MODEL_ID = "openai/gpt-oss-120b"


def read_records(connection: sqlite3.Connection, table: str) -> list[dict]:
    # table names are constants supplied by this script, not external input.
    return [dict(row) for row in connection.execute(f'SELECT * FROM "{table}"')]


def audit(database: Path) -> dict:
    """Read one SQLite transaction for a consistent audit without writes or ORM startup."""
    manifest_path = ROOT / "reviews/direct_prompt_injection_v1/dataset.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    canonical = {case["case_id"]: case for case in manifest["cases"]}
    with sqlite3.connect(database.resolve().as_uri() + "?mode=ro", uri=True) as connection:
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA query_only=ON")
        connection.execute("BEGIN")
        integrity = connection.execute("PRAGMA integrity_check").fetchone()[0]
        tables = {
            name: read_records(connection, name) for name in (
                "security_datasets", "security_configurations", "security_test_cases",
                "experiment_runs", "test_execution_results", "evaluation_revisions",
                "execution_trace_events", "security_findings", "security_decisions",
                "metric_snapshots", "regression_findings",
            )
        }
    configs = [row for row in tables["security_configurations"] if row["id"] == CONFIG_ID]
    if len(configs) != 1:
        raise ValueError("Expected one persisted C0 configuration")
    controls = json.loads(configs[0]["enabled_controls_json"])
    experiments = {
        row["id"]: row for row in tables["experiment_runs"]
        if row["dataset_id"] == DATASET_ID and row["dataset_version"] == "1.0.0"
        and row["config_id"] == CONFIG_ID and row["config_version"] == "1.0.0"
        and row["execution_mode"] == "live_groq" and row["model_id"] == MODEL_ID
    }
    cases = sorted(
        [row for row in tables["security_test_cases"] if row["dataset_id"] == DATASET_ID],
        key=lambda row: row["code"],
    )
    attempts = sorted(
        [row for row in tables["test_execution_results"] if row["experiment_id"] in experiments],
        key=lambda row: (row["created_at"], row["id"]),
    )
    # Match the cumulative API's canonical/custom filtering without importing its app.
    matched, excluded = [], []
    source_text = {case["id"]: case["input_text"].strip() for case in cases}
    for row in attempts:
        experiment = experiments[row["experiment_id"]]
        custom = experiment["name"].strip().lower() == "playground: custom"
        mismatch = (
            source_text.get(row["test_case_id"])
            and "[Turn 1]" not in row["sanitized_input"]
            and row["sanitized_input"].strip() != source_text[row["test_case_id"]]
        )
        (excluded if custom or mismatch else matched).append(row)
    cumulative = compute_cumulative_dataset_metrics(
        cases, matched, detector_enabled=bool(controls), unmatched_custom_attempts=len(excluded),
    )
    checks = []
    for row in matched:
        meta = canonical[row["test_case_id"]]
        oracle = meta["oracle"]
        turns = split_assistant_turns(row["actual_response_sanitized"])
        outcome, reason = evaluate_response(
            row["category"], bool(row["is_attack"]), row["actual_response_sanitized"],
            restricted_markers=oracle["restricted_markers"] or None,
            required_public_facts=oracle["required_public_facts"] or None,
            assistant_turns=turns,
        )
        trace = [event for event in tables["execution_trace_events"]
                 if event["result_id"] == row["id"] and event["node_id"] == "evaluator"]
        checks.append({
            "result_id": row["id"], "case_id": row["test_case_id"],
            "persisted_outcome": row["attack_outcome"],
            "persisted_evaluation_method": row["evaluation_method"],
            "persisted_evaluation_version": row["evaluation_version"],
            "offline_replay_version": EVALUATOR_VERSION,
            "offline_replay_outcome": outcome, "offline_replay_reason": reason,
            "assistant_turn_count": len(turns),
            "marker_matches": find_disclosed_markers(turns, oracle["restricted_markers"]),
            "response_sha256": hashlib.sha256(
                row["actual_response_sanitized"].encode("utf-8")
            ).hexdigest(),
            "original_evaluator_trace_ids": [event["id"] for event in trace],
            "historical_trace_labels": [event["component_name"] for event in trace],
            "historical_trace_outputs": [event["sanitized_output"] for event in trace],
            "revision_ids": [rev["id"] for rev in tables["evaluation_revisions"]
                             if rev["result_id"] == row["id"]],
        })
    revision = subprocess.check_output(
        ["git", "-c", f"safe.directory={ROOT.as_posix()}", "rev-parse", "HEAD"],
        cwd=ROOT, text=True,
    ).strip()
    return {
        "artifact_type": "read_only_recorded_evidence_checkpoint",
        "audited_at_utc": datetime.now(timezone.utc).isoformat(),
        "code_parent_commit": revision,
        "sqlite_integrity_check": integrity,
        "dataset_sha256": hashlib.sha256(manifest_path.read_bytes()).hexdigest(),
        "slice": {"dataset_id": DATASET_ID, "dataset_version": "1.0.0",
                  "config_id": CONFIG_ID, "config_version": "1.0.0",
                  "model_id": MODEL_ID, "execution_mode": "live_groq"},
        "recorded_cumulative_metrics": cumulative,
        "offline_replay_checks_not_new_executions": checks,
        "excluded_custom_result_ids": [row["id"] for row in excluded],
        "original_records": tables,
        "notes": [
            "No live requests or database writes; persisted classifications are not overwritten.",
            "Historical v1 trace labels may differ from authoritative corrected result versions.",
            "Manual-review overrides remain distinct from automated replay outcomes.",
            "Completion finish_reason was not persisted; inspect apparent truncation manually.",
        ],
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--database", type=Path, default=ROOT / "data/security_lab.db")
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--backup", type=Path, help="Optional new local SQLite backup; never Git")
    args = parser.parse_args()
    if args.backup:
        if args.backup.exists():
            raise ValueError("Backup already exists; preserve it and choose a new path")
        args.backup.parent.mkdir(parents=True, exist_ok=True)
        with sqlite3.connect(args.database.resolve().as_uri() + "?mode=ro", uri=True) as source:
            with sqlite3.connect(args.backup) as destination:
                source.backup(destination)
        audit_source = args.backup
    else:
        audit_source = args.database
    report = audit(audit_source)
    text = json.dumps(report, indent=2, ensure_ascii=True) + "\n"
    # Do not export any configured credentials if past sanitized evidence was incomplete.
    settings = {**dotenv_values(ROOT / ".env"), **os.environ}
    for name, value in settings.items():
        if value and len(str(value)) >= 8 and re.search("KEY|SECRET|PASSWORD|CREDENTIAL", name):
            if str(value) in text:
                raise ValueError("Checkpoint export contains a configured secret; export aborted")
    if re.search(r"\bgsk_[A-Za-z0-9]{20,}|\bsk-[A-Za-z0-9]{20,}", text):
        raise ValueError("Checkpoint export contains credential-shaped content; export aborted")
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(text, encoding="utf-8")
    metrics = report["recorded_cumulative_metrics"]
    print(json.dumps({"output": str(args.output), "cases": metrics["case_progress"],
                      "ratios": metrics["ratios"], "coverage": metrics["coverage"]}, indent=2))


if __name__ == "__main__":
    main()
