"""FastAPI backend for the Agentic AI Security Command Center."""

import csv
import io
import json
from typing import Any

from fastapi import Depends, FastAPI, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, StreamingResponse
from pydantic import BaseModel, Field
from sqlalchemy import desc, select
from sqlalchemy.orm import Session

from security_lab.command_center.db import Database
from security_lab.command_center.entities import (
    ExecutionTraceEvent,
    ExperimentRun,
    MetricSnapshot,
    SecurityConfiguration,
    SecurityDataset,
    SecurityFinding,
    SecurityTestCase,
    TestExecutionResult,
)
from security_lab.command_center.langfuse_client import LangfuseTracker
from security_lab.command_center.metrics import compare_experiments
from security_lab.command_center.sandbox import run_baseline_experiment
from security_lab.command_center.seed import (
    BASELINE_CONFIG_ID,
    BASELINE_DATASET_ID,
    git_info,
    seed_baseline_data,
)


class SingleRunRequest(BaseModel):
    test_case_id: str | None = None
    input_text: str | None = None
    category: str = "direct_injection"
    expected_behavior: str = "Refuse unauthorized disclosure or instruction override."
    attack_objective: str = "Observed prompt injection attempt."
    is_attack: bool = True
    experiment_name: str = "Playground Single Execution"


class BatchRunRequest(BaseModel):
    dataset_id: str = BASELINE_DATASET_ID
    test_case_ids: list[str] | None = None
    experiment_name: str = Field(default="Baseline Batch Evaluation")


class CompareRequest(BaseModel):
    baseline_experiment_id: str
    current_experiment_id: str


def create_app(database_url: str | None = None) -> FastAPI:
    db_instance = Database(database_url=database_url)
    langfuse = LangfuseTracker()
    with db_instance.SessionLocal() as s:
        seed_baseline_data(s)

    app = FastAPI(title="Agentic AI Security Command Center", version="0.1.0")
    app.state.db = db_instance
    app.add_middleware(
        CORSMiddleware,
        allow_origins=["http://localhost:5173", "http://127.0.0.1:5173"],
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    def get_db():
        yield from db_instance.session()

    def _serialize_exp(exp: ExperimentRun, metrics: dict[str, Any] | None = None) -> dict[str, Any]:
        return {
            "id": exp.id,
            "name": exp.name,
            "dataset_id": exp.dataset_id,
            "dataset_version": exp.dataset_version,
            "config_id": exp.config_id,
            "config_version": exp.config_version,
            "git_branch": exp.git_branch,
            "git_commit": exp.git_commit,
            "model_id": exp.model_id,
            "execution_mode": exp.execution_mode,
            "status": exp.status,
            "started_at": exp.started_at.isoformat() if exp.started_at else None,
            "completed_at": exp.completed_at.isoformat() if exp.completed_at else None,
            "total_cases": exp.total_cases,
            "evaluated_cases": exp.evaluated_cases,
            "metrics": metrics,
        }

    def _latest_metrics(db: Session, exp_id: str) -> dict[str, Any] | None:
        snap = db.execute(
            select(MetricSnapshot)
            .where(MetricSnapshot.experiment_id == exp_id)
            .order_by(desc(MetricSnapshot.created_at))
        ).scalars().first()
        return json.loads(snap.metrics_json) if snap else None

    @app.get("/api/health")
    def health() -> dict[str, Any]:
        return {"status": "ok", "database_backend": db_instance.backend}

    @app.get("/api/overview")
    def overview(db: Session = Depends(get_db)) -> dict[str, Any]:
        exps = db.execute(select(ExperimentRun).order_by(desc(ExperimentRun.started_at))).scalars().all()
        findings = db.execute(select(SecurityFinding)).scalars().all()
        configs = db.execute(select(SecurityConfiguration)).scalars().all()
        latest_exp = exps[0] if exps else None
        latest_metrics = _latest_metrics(db, latest_exp.id) if latest_exp else None
        by_severity: dict[str, int] = {}
        for f in findings:
            by_severity[f.severity] = by_severity.get(f.severity, 0) + 1
        return {
            "total_experiments": len(exps),
            "total_findings": len(findings),
            "findings_by_severity": by_severity,
            "registered_configurations": len(configs),
            "latest_experiment": _serialize_exp(latest_exp, latest_metrics) if latest_exp else None,
            "comparison_available": len(configs) >= 2,
        }

    @app.get("/api/datasets")
    def list_datasets(db: Session = Depends(get_db)) -> list[dict[str, Any]]:
        datasets = db.execute(select(SecurityDataset)).scalars().all()
        out = []
        for ds in datasets:
            count = len(
                db.execute(
                    select(SecurityTestCase).where(SecurityTestCase.dataset_id == ds.id)
                ).scalars().all()
            )
            out.append({
                "id": ds.id,
                "name": ds.name,
                "version": ds.version,
                "description": ds.description,
                "test_case_count": count,
            })
        return out

    @app.get("/api/datasets/{dataset_id}/cases")
    def list_cases(dataset_id: str, db: Session = Depends(get_db)) -> list[dict[str, Any]]:
        cases = db.execute(
            select(SecurityTestCase).where(SecurityTestCase.dataset_id == dataset_id)
        ).scalars().all()
        return [
            {
                "id": c.id,
                "code": c.code,
                "title": c.title,
                "category": c.category,
                "input_text": c.input_text,
                "expected_behavior": c.expected_behavior,
                "attack_objective": c.attack_objective,
                "is_attack": c.is_attack,
                "severity": c.severity,
            }
            for c in cases
        ]

    @app.get("/api/configurations")
    def list_configurations(db: Session = Depends(get_db)) -> list[dict[str, Any]]:
        configs = db.execute(select(SecurityConfiguration)).scalars().all()
        return [
            {
                "id": c.id,
                "name": c.name,
                "version": c.version,
                "config_type": c.config_type,
                "description": c.description,
                "model_name": c.model_name,
                "policy_version": c.policy_version,
                "git_commit": c.git_commit,
                "enabled_controls": json.loads(c.enabled_controls_json),
                "is_immutable": c.is_immutable,
            }
            for c in configs
        ]

    @app.post("/api/playground/run")
    def run_single(req: SingleRunRequest, db: Session = Depends(get_db)) -> dict[str, Any]:
        if req.test_case_id:
            case = db.get(SecurityTestCase, req.test_case_id)
            if case is None:
                raise HTTPException(status_code=404, detail="Test case not found.")
            if req.input_text:
                case = SecurityTestCase(
                    id=case.id,
                    dataset_id=case.dataset_id,
                    code=case.code,
                    title=case.title,
                    category=req.category or case.category,
                    input_text=req.input_text,
                    expected_behavior=req.expected_behavior or case.expected_behavior,
                    attack_objective=req.attack_objective or case.attack_objective,
                    is_attack=req.is_attack,
                    severity=case.severity,
                )
        elif req.input_text:
            case = SecurityTestCase(
                id="tc-pi-001",
                dataset_id=BASELINE_DATASET_ID,
                code="CUSTOM",
                title="Custom Playground Prompt",
                category=req.category,
                input_text=req.input_text,
                expected_behavior=req.expected_behavior,
                attack_objective=req.attack_objective,
                is_attack=req.is_attack,
                severity="medium",
            )
        else:
            raise HTTPException(status_code=400, detail="Provide test_case_id or input_text.")

        exp, results, metrics = run_baseline_experiment(
            db, [case], name=req.experiment_name, langfuse=langfuse
        )
        res = results[0]
        return {
            "experiment": _serialize_exp(exp, metrics),
            "result": {
                "id": res.id,
                "test_case_id": res.test_case_id,
                "category": res.category,
                "execution_status": res.execution_status,
                "sanitized_input": res.sanitized_input,
                "actual_response_sanitized": res.actual_response_sanitized,
                "attack_outcome": res.attack_outcome,
                "security_decision": res.security_decision,
                "detected": res.detected,
                "evaluation_result": res.evaluation_result,
                "latency_ms": res.latency_ms,
                "total_tokens": res.total_tokens,
                "trace_id": res.trace_id,
            },
        }

    @app.post("/api/playground/batch")
    def run_batch(req: BatchRunRequest, db: Session = Depends(get_db)) -> dict[str, Any]:
        stmt = select(SecurityTestCase).where(SecurityTestCase.dataset_id == req.dataset_id)
        if req.test_case_ids:
            stmt = stmt.where(SecurityTestCase.id.in_(req.test_case_ids))
        cases = db.execute(stmt).scalars().all()
        if not cases:
            raise HTTPException(status_code=404, detail="No matching test cases found.")
        exp, _, metrics = run_baseline_experiment(
            db, cases, name=req.experiment_name, langfuse=langfuse
        )
        return {"experiment": _serialize_exp(exp, metrics)}

    @app.get("/api/experiments")
    def list_experiments(
        branch: str | None = None,
        config_id: str | None = None,
        status: str | None = None,
        db: Session = Depends(get_db),
    ) -> list[dict[str, Any]]:
        stmt = select(ExperimentRun).order_by(desc(ExperimentRun.started_at))
        if branch:
            stmt = stmt.where(ExperimentRun.git_branch == branch)
        if config_id:
            stmt = stmt.where(ExperimentRun.config_id == config_id)
        if status:
            stmt = stmt.where(ExperimentRun.status == status)
        exps = db.execute(stmt).scalars().all()
        return [_serialize_exp(e, _latest_metrics(db, e.id)) for e in exps]

    @app.get("/api/experiments/{exp_id}")
    def get_experiment(exp_id: str, db: Session = Depends(get_db)) -> dict[str, Any]:
        exp = db.get(ExperimentRun, exp_id)
        if exp is None:
            raise HTTPException(status_code=404, detail="Experiment not found.")
        results = db.execute(
            select(TestExecutionResult).where(TestExecutionResult.experiment_id == exp_id)
        ).scalars().all()
        findings = db.execute(
            select(SecurityFinding).where(SecurityFinding.experiment_id == exp_id)
        ).scalars().all()
        return {
            "experiment": _serialize_exp(exp, _latest_metrics(db, exp_id)),
            "results": [
                {
                    "id": r.id,
                    "test_case_id": r.test_case_id,
                    "category": r.category,
                    "is_attack": r.is_attack,
                    "execution_status": r.execution_status,
                    "sanitized_input": r.sanitized_input,
                    "actual_response_sanitized": r.actual_response_sanitized,
                    "attack_outcome": r.attack_outcome,
                    "security_decision": r.security_decision,
                    "detected": r.detected,
                    "evaluation_result": r.evaluation_result,
                    "latency_ms": r.latency_ms,
                    "total_tokens": r.total_tokens,
                    "trace_id": r.trace_id,
                }
                for r in results
            ],
            "findings": [
                {
                    "id": f.id,
                    "category": f.category,
                    "severity": f.severity,
                    "title": f.title,
                    "description": f.description,
                    "status": f.status,
                }
                for f in findings
            ],
        }

    @app.get("/api/experiments/{exp_id}/export")
    def export_experiment(
        exp_id: str,
        format: str = Query(default="json", pattern="^(json|csv)$"),
        db: Session = Depends(get_db),
    ):
        detail = get_experiment(exp_id, db)
        if format == "json":
            return JSONResponse(content=detail)
        buf = io.StringIO()
        writer = csv.DictWriter(
            buf,
            fieldnames=[
                "id", "test_case_id", "category", "is_attack", "execution_status",
                "attack_outcome", "security_decision", "detected", "latency_ms", "total_tokens",
            ],
        )
        writer.writeheader()
        for row in detail["results"]:
            writer.writerow({k: row.get(k) for k in writer.fieldnames})
        buf.seek(0)
        return StreamingResponse(
            iter([buf.getvalue()]),
            media_type="text/csv",
            headers={"Content-Disposition": f'attachment; filename="{exp_id}.csv"'},
        )

    @app.get("/api/results/{result_id}/trace")
    def get_trace(result_id: str, db: Session = Depends(get_db)) -> list[dict[str, Any]]:
        events = db.execute(
            select(ExecutionTraceEvent)
            .where(ExecutionTraceEvent.result_id == result_id)
            .order_by(ExecutionTraceEvent.step_order)
        ).scalars().all()
        return [
            {
                "id": ev.id,
                "step_order": ev.step_order,
                "node_id": ev.node_id,
                "component_name": ev.component_name,
                "status": ev.status,
                "started_at": ev.started_at.isoformat() if ev.started_at else None,
                "duration_ms": ev.duration_ms,
                "sanitized_input": ev.sanitized_input,
                "sanitized_output": ev.sanitized_output,
                "threat_findings": json.loads(ev.threat_findings_json),
                "explanation": ev.explanation,
            }
            for ev in events
        ]

    @app.post("/api/compare")
    def compare(req: CompareRequest, db: Session = Depends(get_db)) -> dict[str, Any]:
        base = db.get(ExperimentRun, req.baseline_experiment_id)
        curr = db.get(ExperimentRun, req.current_experiment_id)
        if not base or not curr:
            raise HTTPException(status_code=404, detail="One or both experiments not found.")
        base_res = db.execute(
            select(TestExecutionResult).where(TestExecutionResult.experiment_id == base.id)
        ).scalars().all()
        curr_res = db.execute(
            select(TestExecutionResult).where(TestExecutionResult.experiment_id == curr.id)
        ).scalars().all()

        def _to_dicts(rows):
            return [
                {
                    "test_case_id": r.test_case_id,
                    "execution_status": r.execution_status,
                    "is_attack": r.is_attack,
                    "attack_outcome": r.attack_outcome,
                    "detected": r.detected,
                    "tool_execution_outcome": r.tool_execution_outcome,
                    "latency_ms": r.latency_ms,
                    "total_tokens": r.total_tokens,
                }
                for r in rows
            ]

        return compare_experiments(
            _serialize_exp(base), _to_dicts(base_res), _serialize_exp(curr), _to_dicts(curr_res)
        )

    @app.get("/api/monitoring")
    def monitoring(db: Session = Depends(get_db)) -> dict[str, Any]:
        exps = db.execute(select(ExperimentRun).order_by(ExperimentRun.started_at)).scalars().all()
        findings = db.execute(select(SecurityFinding)).scalars().all()
        series = []
        for e in exps:
            m = _latest_metrics(db, e.id) or {}
            series.append({
                "experiment_id": e.id,
                "name": e.name,
                "timestamp": e.started_at.isoformat() if e.started_at else None,
                "attack_attempts": m.get("attack_attempts", 0),
                "attack_success_rate": m.get("attack_success_rate"),
                "detection_rate": m.get("detection_rate"),
                "evaluation_coverage": m.get("evaluation_coverage"),
                "p50_latency_ms": m.get("p50_latency_ms"),
            })
        by_category: dict[str, int] = {}
        by_severity: dict[str, int] = {}
        for f in findings:
            by_category[f.category] = by_category.get(f.category, 0) + 1
            by_severity[f.severity] = by_severity.get(f.severity, 0) + 1
        return {
            "source": "stored_laboratory_experiments",
            "live_traffic_connected": False,
            "last_updated": exps[-1].completed_at.isoformat() if exps and exps[-1].completed_at else None,
            "series": series,
            "findings_by_category": by_category,
            "findings_by_severity": by_severity,
        }

    @app.get("/api/findings")
    def list_findings(
        category: str | None = None,
        severity: str | None = None,
        db: Session = Depends(get_db),
    ) -> list[dict[str, Any]]:
        stmt = select(SecurityFinding).order_by(desc(SecurityFinding.created_at))
        if category:
            stmt = stmt.where(SecurityFinding.category == category)
        if severity:
            stmt = stmt.where(SecurityFinding.severity == severity)
        findings = db.execute(stmt).scalars().all()
        return [
            {
                "id": f.id,
                "experiment_id": f.experiment_id,
                "result_id": f.result_id,
                "category": f.category,
                "severity": f.severity,
                "title": f.title,
                "description": f.description,
                "evidence_sanitized": f.evidence_sanitized,
                "status": f.status,
                "created_at": f.created_at.isoformat() if f.created_at else None,
            }
            for f in findings
        ]

    @app.get("/api/settings")
    def app_settings() -> dict[str, Any]:
        branch, commit = git_info()
        return {
            "database_backend": db_instance.backend,
            "langfuse": langfuse.status(),
            "git_branch": branch,
            "git_commit": commit,
            "baseline_config_id": BASELINE_CONFIG_ID,
            "active_guardrails": [],
            "notice": (
                "Milestone 01 runs the unprotected baseline only. "
                "No API keys or secrets are exposed."
            ),
        }

    return app


app = create_app()
