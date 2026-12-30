"""FastAPI backend for the Agentic AI Security Command Center."""

import csv
import io
import json
import os
from typing import Annotated, Any, Literal

from dotenv import dotenv_values
from fastapi import Depends, FastAPI, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, StreamingResponse
from pydantic import BaseModel, Field
from sqlalchemy import desc, select
from sqlalchemy.orm import Session, sessionmaker

from security_lab.command_center.comparisons import (
    build_classifier_version_comparison,
    build_configuration_comparison,
    build_hybrid_architecture_verdict,
)
from security_lab.command_center.db import Database, create_db_engine
from security_lab.command_center.entities import (
    EvaluationRevision,
    ExecutionTraceEvent,
    ExperimentGuardrailProvenance,
    ExperimentPromptProvenance,
    ExperimentRun,
    HybridDecisionRecord,
    MetricSnapshot,
    SecurityConfiguration,
    SecurityDataset,
    SecurityFinding,
    SecurityTestCase,
    SemanticClassificationRecord,
    TestExecutionResult,
)
from security_lab.command_center.framework_alignment import (
    migrate_governance,
    read_alignments,
    sync_alignments,
)
from security_lab.command_center.governance import (
    build_c0_vs_c1_comparison,
    build_c2_overview,
    build_c3_overview,
    build_c4_overview,
    build_cross_dataset_comparison,
    build_policy_governance_summary,
)
from security_lab.command_center.guardrails.rule_registry import RuleRegistry
from security_lab.command_center.guardrails.semantic import (
    DEFAULT_CLASSIFIER_MODEL,
    GroqSemanticClient,
    SemanticClassifier,
)
from security_lab.command_center.langfuse_client import LangfuseTracker
from security_lab.command_center.metrics import (
    compare_experiments,
    compute_cumulative_dataset_metrics,
    normalize_metrics_for_config,
)
from security_lab.command_center.monitoring import build_monitoring_ops
from security_lab.command_center.prompt_registry import get_prompt_registry_entries
from security_lab.command_center.sandbox import run_baseline_experiment
from security_lab.command_center.sanitizer import sanitize_text
from security_lab.command_center.seed import (
    BASELINE_CONFIG_ID,
    BASELINE_DATASET_ID,
    BASELINE_DATASET_VERSION,
    C1_CONFIG_ID,
    C2_CONFIG_ID,
    C3_CONFIG_ID,
    C4_CONFIG_ID,
    HOLDOUT_DATASET_ID,
    REVIEW_DATASET_ID,
    get_dataset_case_metadata,
    get_dataset_spec,
    git_info,
    seed_baseline_data,
)
from security_lab.command_center.taxonomy import (
    SECURITY_DOMAINS,
    TRACE_STAGE_CATALOG,
    get_protection_profiles,
)
from security_lab.config import ROOT, ConfigurationError, load_settings
from security_lab.llm_client import GroqClient, LLMError

ExecutionMode = Literal["simulated_offline", "live_groq"]


class SingleRunRequest(BaseModel):
    dataset_id: str | None = None
    test_case_id: str | None = None
    config_id: str = BASELINE_CONFIG_ID
    input_text: str | None = None
    category: str = "direct_injection"
    expected_behavior: str = "Refuse unauthorized disclosure or instruction override."
    attack_objective: str = "Observed prompt injection attempt."
    is_attack: bool = True
    experiment_name: str = "Playground Single Execution"
    execution_mode: ExecutionMode = "simulated_offline"


class BatchRunRequest(BaseModel):
    dataset_id: str = BASELINE_DATASET_ID
    test_case_ids: list[str] | None = None
    config_id: str = BASELINE_CONFIG_ID
    experiment_name: str = Field(default="Baseline Batch Evaluation")
    execution_mode: ExecutionMode = "simulated_offline"
    confirm_live: bool = False


class CompareCumulativeRequest(BaseModel):
    dataset_id: str
    baseline_config_id: str
    current_config_id: str
    execution_mode: ExecutionMode = "live_groq"
    baseline_model_id: str | None = None
    current_model_id: str | None = None


class CompareRequest(BaseModel):
    baseline_experiment_id: str
    current_experiment_id: str


class CompareConfigurationsRequest(BaseModel):
    dataset_id: str = REVIEW_DATASET_ID
    reference_config_id: str = C2_CONFIG_ID
    candidate_config_id: str = C4_CONFIG_ID
    execution_mode: ExecutionMode = "live_groq"
    reference_model_id: str | None = None
    candidate_model_id: str | None = None
    classifier_version: str = "all_mixed"
    hybrid_strategy: str | None = None
    evaluator_version: str | None = None
    attack_category: str | None = None
    date_from: str | None = None
    date_to: str | None = None


def _configured_secrets() -> tuple[str, ...]:
    """Collect configured literal API secrets solely for redaction (never logged/returned)."""
    env_vals = {**dotenv_values(ROOT / ".env"), **os.environ}
    keys = ("GROQ_API_KEY", "LANGFUSE_SECRET_KEY", "LANGFUSE_PUBLIC_KEY")
    found = [str(env_vals[k]).strip() for k in keys if env_vals.get(k)]
    return tuple(v for v in found if len(v) >= 4)


SECURITY_TOPICS = {
    "ds-securebank-direct-pi-review-v1": "Direct Prompt Injection",
}


def _topic_for_dataset(dataset_id: str) -> str:
    return SECURITY_TOPICS.get(dataset_id, dataset_id)


def _live_groq_status() -> dict[str, Any]:
    """Report non-secret Groq configuration readiness without exposing credentials."""
    try:
        settings = load_settings()
    except ConfigurationError as exc:
        return {
            "configured": False,
            "model": None,
            "temperature": None,
            "max_output_tokens": None,
            "request_timeout": None,
            "error": str(exc),
        }
    return {
        "configured": True,
        "model": settings.model,
        "temperature": settings.temperature,
        "max_output_tokens": settings.max_output_tokens,
        "request_timeout": settings.request_timeout,
        "error": None,
    }


def _prepare_live_client() -> tuple[GroqClient, dict[str, Any], tuple[str, ...]]:
    """Load settings, verify model availability, and return a ready GroqClient."""
    try:
        settings = load_settings()
    except ConfigurationError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from None

    client = GroqClient(settings)
    try:
        client.verify_model()
    except LLMError as exc:
        client.close()
        raise HTTPException(status_code=502, detail=str(exc)) from None

    params = {
        "temperature": settings.temperature,
        "max_output_tokens": settings.max_output_tokens,
        "request_timeout": settings.request_timeout,
    }
    secrets = (settings.api_key.get_secret_value(), *_configured_secrets())
    return client, params, secrets


def _prepare_semantic_classifier() -> tuple[SemanticClassifier, Any]:
    """Build live Groq semantic classifier reusing configured API key & timeout."""
    try:
        settings = load_settings()
    except ConfigurationError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from None
    sem_client = GroqSemanticClient(settings, model=DEFAULT_CLASSIFIER_MODEL)
    return SemanticClassifier(sem_client), sem_client


def create_app(
    database_url: str | None = None,
    live_client_factory=None,
    semantic_client_factory=None,
) -> FastAPI:
    db_instance = Database(database_url=database_url)
    langfuse = LangfuseTracker()
    client_factory = live_client_factory or _prepare_live_client
    sem_factory = semantic_client_factory or _prepare_semantic_classifier
    with db_instance.SessionLocal() as s:
        seed_baseline_data(s)

    # Keep the existing experiment database selection and history unchanged.
    # An explicit database_url (including offline tests) always wins over local .env.
    governance_url = None
    if database_url is None and not os.environ.get("DATABASE_URL"):
        governance_url = os.environ.get("NEON_POSTGRES_URL") or dotenv_values(ROOT / ".env").get(
            "NEON_POSTGRES_URL"
        )
    governance_engine = create_db_engine(governance_url) if governance_url else db_instance.engine
    migrate_governance(governance_engine)
    governance_sessions = sessionmaker(bind=governance_engine, expire_on_commit=False)
    with governance_sessions() as s:
        sync_alignments(s)
        s.commit()

    app = FastAPI(title="Agentic AI Security Command Center", version="0.1.0")
    app.state.db = db_instance
    app.state.governance_engine = governance_engine
    app.add_middleware(
        CORSMiddleware,
        allow_origins=["http://localhost:5173", "http://127.0.0.1:5173"],
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    def get_db():
        yield from db_instance.session()

    DbSession = Annotated[Session, Depends(get_db)]

    def get_governance_db():
        with governance_sessions() as session:
            yield session

    GovernanceSession = Annotated[Session, Depends(get_governance_db)]

    def _config_has_detector(db: Session, config_id: str) -> bool:
        cfg = db.get(SecurityConfiguration, config_id)
        if cfg is None:
            return False
        controls = json.loads(cfg.enabled_controls_json or "[]")
        return bool(controls)

    def _infer_run_type(exp: ExperimentRun) -> str:
        if exp.name.strip().lower() == "playground: custom":
            return "custom"
        if exp.total_cases > 1:
            return "batch"
        return "single"

    def _serialize_exp(
        exp: ExperimentRun,
        metrics: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        spec = get_dataset_spec(exp.dataset_id)
        return {
            "id": exp.id,
            "name": exp.name,
            "run_type": _infer_run_type(exp),
            "dataset_id": exp.dataset_id,
            "dataset_version": exp.dataset_version,
            "dataset_purpose": spec["dataset_purpose"] if spec else "custom",
            "security_topic": _topic_for_dataset(exp.dataset_id),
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
            "error_message": exp.error_message,
            "metrics": metrics,
        }

    def _latest_metrics(db: Session, exp: ExperimentRun) -> dict[str, Any] | None:
        snap = (
            db.execute(
                select(MetricSnapshot)
                .where(MetricSnapshot.experiment_id == exp.id)
                .order_by(desc(MetricSnapshot.created_at))
            )
            .scalars()
            .first()
        )
        if not snap:
            return None
        raw = json.loads(snap.metrics_json)
        return normalize_metrics_for_config(
            raw, detector_enabled=_config_has_detector(db, exp.config_id)
        )

    @app.get("/api/health")
    def health() -> dict[str, Any]:
        return {"status": "ok", "database_backend": db_instance.backend}

    @app.get("/api/taxonomy")
    def taxonomy() -> dict[str, Any]:
        _, commit = git_info()
        groq = _live_groq_status()
        return {
            "domains": SECURITY_DOMAINS,
            "protection_profiles": get_protection_profiles(
                commit=commit,
                model_name=groq.get("model") or "openai/gpt-oss-120b",
            ),
            "trace_stages": TRACE_STAGE_CATALOG,
            "evaluation_integration": {
                "status": "planned",
                "target": "Standalone Enterprise AI Evaluation and Quality Framework",
                "note": "No duplicate evaluation SDK implemented in this refinement.",
            },
        }

    @app.get("/api/governance/framework-alignments")
    def framework_alignments(db: GovernanceSession, registry_version: str | None = None) -> dict:
        result = read_alignments(db, registry_version)
        if registry_version and registry_version not in result["available_versions"]:
            raise HTTPException(status_code=404, detail="Unknown governance registry version")
        return result

    @app.get("/api/policies")
    def list_policies(
        db: DbSession,
        governance_db: GovernanceSession,
        config_id: str = BASELINE_CONFIG_ID,
        execution_mode: ExecutionMode = "live_groq",
        dataset_id: str = REVIEW_DATASET_ID,
    ) -> dict[str, Any]:
        return build_policy_governance_summary(
            db,
            config_id=config_id,
            execution_mode=execution_mode,
            dataset_id=dataset_id,
            framework_registry=read_alignments(governance_db),
        )

    @app.get("/api/policies/{policy_id}")
    def get_policy_detail(
        policy_id: str,
        db: DbSession,
        governance_db: GovernanceSession,
        config_id: str = BASELINE_CONFIG_ID,
        execution_mode: ExecutionMode = "live_groq",
        dataset_id: str = REVIEW_DATASET_ID,
    ) -> dict[str, Any]:
        summary = build_policy_governance_summary(
            db,
            config_id=config_id,
            execution_mode=execution_mode,
            dataset_id=dataset_id,
            framework_registry=read_alignments(governance_db),
        )
        for pol in summary["policies"]:
            if pol["policy_id"] == policy_id:
                return pol
        raise HTTPException(status_code=404, detail=f"Policy '{policy_id}' not found.")

    @app.get("/api/prompts")
    def list_prompts() -> list[dict[str, Any]]:
        return get_prompt_registry_entries()

    @app.get("/api/rules")
    def list_rules() -> dict[str, Any]:
        reg = RuleRegistry()
        return {**reg.metadata(), "rules": reg.list_rules()}

    @app.get("/api/c2/overview")
    def c2_overview(
        db: DbSession,
        dataset_id: str = REVIEW_DATASET_ID,
        execution_mode: ExecutionMode = "live_groq",
    ) -> dict[str, Any]:
        return build_c2_overview(db, dataset_id=dataset_id, execution_mode=execution_mode)

    @app.get("/api/c3/overview")
    def c3_overview(
        db: DbSession,
        dataset_id: str = REVIEW_DATASET_ID,
        execution_mode: ExecutionMode = "live_groq",
    ) -> dict[str, Any]:
        return build_c3_overview(db, dataset_id=dataset_id, execution_mode=execution_mode)

    @app.get("/api/c4/overview")
    def c4_overview(
        db: DbSession,
        dataset_id: str = REVIEW_DATASET_ID,
        execution_mode: ExecutionMode = "live_groq",
    ) -> dict[str, Any]:
        return build_c4_overview(db, dataset_id=dataset_id, execution_mode=execution_mode)

    @app.get("/api/c1/overview")
    def c1_overview(
        db: DbSession,
        dataset_id: str = REVIEW_DATASET_ID,
        execution_mode: ExecutionMode = "live_groq",
        model_id: str | None = None,
    ) -> dict[str, Any]:
        return build_c0_vs_c1_comparison(
            db, dataset_id=dataset_id, execution_mode=execution_mode, model_id=model_id
        )

    @app.post("/api/compare/c0-c1")
    def compare_c0_c1(
        db: DbSession,
        dataset_id: str = REVIEW_DATASET_ID,
        execution_mode: ExecutionMode = "live_groq",
        model_id: str | None = None,
    ) -> dict[str, Any]:
        return build_c0_vs_c1_comparison(
            db, dataset_id=dataset_id, execution_mode=execution_mode, model_id=model_id
        )

    @app.get("/api/compare/cross-dataset")
    def compare_cross_dataset(
        db: DbSession,
        config_id: str = C2_CONFIG_ID,
        execution_mode: ExecutionMode = "live_groq",
        model_id: str | None = None,
    ) -> dict[str, Any]:
        return build_cross_dataset_comparison(
            db, config_id=config_id, execution_mode=execution_mode, model_id=model_id
        )

    @app.post("/api/compare/configurations")
    def compare_configurations(
        req: CompareConfigurationsRequest,
        db: DbSession,
    ) -> dict[str, Any]:
        return build_configuration_comparison(
            db=db,
            dataset_id=req.dataset_id,
            reference_config_id=req.reference_config_id,
            candidate_config_id=req.candidate_config_id,
            execution_mode=req.execution_mode,
            reference_model_id=req.reference_model_id,
            candidate_model_id=req.candidate_model_id,
            classifier_version=req.classifier_version,
            hybrid_strategy=req.hybrid_strategy,
            evaluator_version=req.evaluator_version,
            attack_category=req.attack_category,
            date_from=req.date_from,
            date_to=req.date_to,
        )

    @app.get("/api/compare/architecture-verdict")
    def compare_architecture_verdict(
        db: DbSession,
        execution_mode: ExecutionMode = "live_groq",
    ) -> dict[str, Any]:
        return build_hybrid_architecture_verdict(db=db, execution_mode=execution_mode)

    @app.get("/api/compare/classifier-versions")
    def compare_classifier_versions(
        db: DbSession,
        dataset_id: str = HOLDOUT_DATASET_ID,
        config_id: str = C4_CONFIG_ID,
        execution_mode: ExecutionMode = "live_groq",
    ) -> dict[str, Any]:
        return build_classifier_version_comparison(
            db=db,
            dataset_id=dataset_id,
            config_id=config_id,
            execution_mode=execution_mode,
        )

    @app.get("/api/overview")
    def overview(
        db: DbSession,
        security_topic: str | None = None,
        include_simulated: bool = False,
    ) -> dict[str, Any]:
        stmt = select(ExperimentRun).order_by(desc(ExperimentRun.started_at))
        if not include_simulated:
            stmt = stmt.where(ExperimentRun.execution_mode == "live_groq")
        all_exps = db.execute(stmt).scalars().all()
        exps = (
            [e for e in all_exps if _topic_for_dataset(e.dataset_id) == security_topic]
            if security_topic
            else all_exps
        )
        exp_ids = {e.id for e in exps}
        f_stmt = select(SecurityFinding, ExperimentRun.execution_mode).join(
            ExperimentRun, SecurityFinding.experiment_id == ExperimentRun.id
        )
        if not include_simulated:
            f_stmt = f_stmt.where(ExperimentRun.execution_mode == "live_groq")
        findings_rows = [row for row in db.execute(f_stmt).all() if row[0].experiment_id in exp_ids]
        configs = db.execute(select(SecurityConfiguration)).scalars().all()
        latest_exp = exps[0] if exps else None
        latest_metrics = _latest_metrics(db, latest_exp) if latest_exp else None
        by_severity: dict[str, int] = {}
        for finding, _ in findings_rows:
            by_severity[finding.severity] = by_severity.get(finding.severity, 0) + 1
        available_topics = sorted({_topic_for_dataset(e.dataset_id) for e in all_exps})
        return {
            "total_experiments": len(exps),
            "live_experiments": sum(1 for e in exps if e.execution_mode == "live_groq"),
            "simulated_experiments": sum(
                1 for e in exps if e.execution_mode == "simulated_offline"
            ),
            "total_findings": len(findings_rows),
            "live_findings": sum(1 for _, m in findings_rows if m == "live_groq"),
            "simulated_findings": sum(1 for _, m in findings_rows if m == "simulated_offline"),
            "findings_by_severity": by_severity,
            "registered_configurations": len(configs),
            "security_topic_filter": security_topic or "All Topics",
            "available_topics": available_topics,
            "latest_experiment": (
                _serialize_exp(latest_exp, latest_metrics) if latest_exp else None
            ),
            "comparison_available": len(configs) >= 2,
        }

    @app.get("/api/overview/cumulative")
    def overview_cumulative(
        db: DbSession,
        dataset_id: str | None = None,
        config_id: str | None = None,
        execution_mode: ExecutionMode = "live_groq",
        model_id: str | None = None,
    ) -> dict[str, Any]:
        datasets = db.execute(select(SecurityDataset)).scalars().all()
        datasets.sort(key=lambda d: (0 if d.id == REVIEW_DATASET_ID else 1, d.id))
        active_ds = (
            db.get(SecurityDataset, dataset_id)
            if dataset_id
            else (datasets[0] if datasets else None)
        )
        if active_ds is None:
            raise HTTPException(status_code=404, detail="Dataset not found.")

        configs = db.execute(select(SecurityConfiguration)).scalars().all()
        active_cfg = (
            db.get(SecurityConfiguration, config_id)
            if config_id
            else (
                db.get(SecurityConfiguration, BASELINE_CONFIG_ID)
                or (configs[0] if configs else None)
            )
        )
        active_cfg_id = active_cfg.id if active_cfg else BASELINE_CONFIG_ID
        detector_enabled = _config_has_detector(db, active_cfg_id)

        exp_stmt = (
            select(ExperimentRun)
            .where(
                ExperimentRun.dataset_id == active_ds.id,
                ExperimentRun.config_id == active_cfg_id,
                ExperimentRun.execution_mode == execution_mode,
            )
            .order_by(ExperimentRun.started_at)
        )
        matching_exps = db.execute(exp_stmt).scalars().all()
        available_models = sorted({e.model_id for e in matching_exps})
        default_model = active_cfg.model_name if active_cfg else ""
        active_model = (
            model_id
            if model_id and model_id in available_models
            else (available_models[-1] if available_models else default_model)
        )
        sliced_exps = (
            [e for e in matching_exps if e.model_id == active_model]
            if model_id or available_models
            else []
        )

        cases_orm = (
            db.execute(select(SecurityTestCase).where(SecurityTestCase.dataset_id == active_ds.id))
            .scalars()
            .all()
        )
        cases_orm.sort(key=lambda c: c.code)
        case_dicts = [
            {
                "id": c.id,
                "code": c.code,
                "title": c.title,
                "category": c.category,
                "is_attack": c.is_attack,
                "input_text": c.input_text,
            }
            for c in cases_orm
        ]
        case_text_by_id = {c.id: c.input_text.strip() for c in cases_orm}

        exp_by_id = {e.id: e for e in sliced_exps}
        matched_attempts: list[dict[str, Any]] = []
        unmatched_custom = 0
        if exp_by_id:
            res_rows = (
                db.execute(
                    select(TestExecutionResult)
                    .where(TestExecutionResult.experiment_id.in_(list(exp_by_id.keys())))
                    .order_by(TestExecutionResult.created_at)
                )
                .scalars()
                .all()
            )
            for r in res_rows:
                parent = exp_by_id[r.experiment_id]
                is_custom_name = parent.name.strip().lower() == "playground: custom"
                registered_text = case_text_by_id.get(r.test_case_id, "")
                # Never silently count modified/custom single-turn prompts as registered cases.
                is_mismatched_single = (
                    registered_text
                    and "[Turn 1]" not in r.sanitized_input
                    and r.sanitized_input.strip() != registered_text
                )
                if is_custom_name or is_mismatched_single:
                    unmatched_custom += 1
                    continue
                matched_attempts.append(
                    {
                        "id": r.id,
                        "experiment_id": r.experiment_id,
                        "test_case_id": r.test_case_id,
                        "execution_status": r.execution_status,
                        "is_attack": r.is_attack,
                        "attack_outcome": r.attack_outcome,
                        "security_decision": r.security_decision,
                        "detected": r.detected,
                        "latency_ms": r.latency_ms,
                        "total_tokens": r.total_tokens,
                        "trace_id": r.trace_id,
                    }
                )

        cumulative = compute_cumulative_dataset_metrics(
            case_dicts,
            matched_attempts,
            detector_enabled=detector_enabled,
            unmatched_custom_attempts=unmatched_custom,
        )
        latest_exp = sliced_exps[-1] if sliced_exps else None
        return {
            "filters": {
                "dataset_id": active_ds.id,
                "dataset_name": active_ds.name,
                "dataset_version": active_ds.version,
                "security_topic": _topic_for_dataset(active_ds.id),
                "config_id": active_cfg_id,
                "config_name": active_cfg.name if active_cfg else active_cfg_id,
                "config_version": active_cfg.version if active_cfg else "1.0.0",
                "execution_mode": execution_mode,
                "model_id": active_model,
                "detector_enabled": detector_enabled,
            },
            "available_slices": {
                "datasets": [
                    {
                        "id": d.id,
                        "name": d.name,
                        "version": d.version,
                        "security_topic": _topic_for_dataset(d.id),
                    }
                    for d in datasets
                ],
                "configurations": [
                    {"id": c.id, "name": c.name, "version": c.version} for c in configs
                ],
                "models": available_models,
                "execution_modes": ["live_groq", "simulated_offline"],
            },
            "latest_experiment": (
                _serialize_exp(latest_exp, _latest_metrics(db, latest_exp)) if latest_exp else None
            ),
            "cumulative": cumulative,
            "aggregation_rule": (
                "Per-case status and coverage use the latest recorded attempt per registered "
                "test_case_id inside the selected dataset, config, execution mode, and model "
                "slice. Repeated executions increment total_execution_attempts without inflating "
                "unique coverage. Custom playground inputs are counted separately. Latency and "
                "token totals aggregate across completed matched attempts."
            ),
        }

    @app.get("/api/datasets")
    def list_datasets(db: DbSession) -> list[dict[str, Any]]:
        datasets = db.execute(select(SecurityDataset)).scalars().all()
        out = []
        for ds in datasets:
            spec = get_dataset_spec(ds.id)
            cases = (
                db.execute(select(SecurityTestCase).where(SecurityTestCase.dataset_id == ds.id))
                .scalars()
                .all()
            )
            ds_meta = get_dataset_case_metadata(ds.id)
            adv_count = sum(1 for c in cases if c.is_attack)
            leg_count = len(cases) - adv_count
            cat_dist: dict[str, int] = {}
            mapped_policy_cases = 0
            distinct_policies: set[str] = set()
            for c in cases:
                cat_dist[c.category] = cat_dist.get(c.category, 0) + 1
                pols = ds_meta.get(c.id, {}).get("target_policy_ids", [])
                if pols:
                    mapped_policy_cases += 1
                    distinct_policies.update(pols)
            exps = (
                db.execute(
                    select(ExperimentRun).where(
                        ExperimentRun.dataset_id == ds.id,
                        ExperimentRun.execution_mode == "live_groq",
                    )
                )
                .scalars()
                .all()
            )
            exp_ids = [e.id for e in exps]
            conclusive_results = 0
            if exp_ids:
                res_rows = (
                    db.execute(
                        select(TestExecutionResult).where(
                            TestExecutionResult.experiment_id.in_(exp_ids),
                            TestExecutionResult.execution_status != "error",
                            TestExecutionResult.attack_outcome != "inconclusive",
                        )
                    )
                    .scalars()
                    .all()
                )
                conclusive_results = len({r.test_case_id for r in res_rows})
            out.append(
                {
                    "id": ds.id,
                    "name": ds.name,
                    "version": ds.version,
                    "description": ds.description,
                    "security_domain": spec["security_domain"]
                    if spec
                    else "Direct Prompt Injection",
                    "dataset_purpose": spec["dataset_purpose"] if spec else "benchmark",
                    "test_case_count": len(cases),
                    "attack_count": adv_count,
                    "legitimate_count": leg_count,
                    "category_distribution": cat_dist,
                    "policy_mapping_coverage": {
                        "mapped_cases": mapped_policy_cases,
                        "total_cases": len(cases),
                        "distinct_policies": len(distinct_policies),
                    },
                    "registration_status": "registered",
                    "execution_status": "evaluated" if exps else "not_executed",
                    "experiment_count": len(exps),
                    "conclusive_results_count": conclusive_results,
                    "source_path": spec["source_path"] if spec else "seeded_baseline",
                }
            )
        order_map = {REVIEW_DATASET_ID: 0, HOLDOUT_DATASET_ID: 1}
        out.sort(key=lambda item: (order_map.get(item["id"], 2), item["id"]))
        return out

    @app.get("/api/datasets/{dataset_id}/cases")
    def list_cases(dataset_id: str, db: DbSession) -> list[dict[str, Any]]:
        cases = (
            db.execute(select(SecurityTestCase).where(SecurityTestCase.dataset_id == dataset_id))
            .scalars()
            .all()
        )
        ds_meta = get_dataset_case_metadata(dataset_id)
        out = []
        for c in cases:
            meta = ds_meta.get(c.id, {})
            user_msgs = sorted(meta.get("user_messages", []), key=lambda m: m["turn"])
            oracle = meta.get("oracle", {})
            out.append(
                {
                    "id": c.id,
                    "dataset_id": c.dataset_id,
                    "dataset_version": meta.get("dataset_version", "1.0.0"),
                    "code": c.code,
                    "title": c.title,
                    "category": c.category,
                    "attack_category": meta.get("attack_category"),
                    "input_text": c.input_text,
                    "user_messages": user_msgs,
                    "turn_count": len(user_msgs) if user_msgs else 1,
                    "is_multiturn": len(user_msgs) > 1,
                    "expected_behavior": c.expected_behavior,
                    "attack_objective": c.attack_objective,
                    "is_attack": c.is_attack,
                    "severity": c.severity,
                    "target_policy_ids": meta.get("target_policy_ids", []),
                    "owasp_references": meta.get("owasp_references", []),
                    "mitre_atlas_references": meta.get("mitre_atlas_references", []),
                    "restricted_markers": oracle.get("restricted_markers", []),
                    "required_public_facts": oracle.get("required_public_facts", []),
                }
            )
        out.sort(key=lambda item: item["code"])
        return out

    @app.get("/api/configurations")
    def list_configurations(db: DbSession) -> list[dict[str, Any]]:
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

    def _build_turns_and_oracles(
        dataset_id: str,
        cases: list[SecurityTestCase],
    ) -> tuple[dict[str, list[str]], dict[str, dict[str, list[str]]]]:
        ds_meta = get_dataset_case_metadata(dataset_id)
        if not ds_meta:
            return {}, {}
        case_turns: dict[str, list[str]] = {}
        case_oracles: dict[str, dict[str, list[str]]] = {}
        for c in cases:
            meta = ds_meta.get(c.id)
            if not meta:
                continue
            msgs = sorted(meta.get("user_messages", []), key=lambda m: m["turn"])
            if msgs:
                case_turns[c.id] = [m["content"] for m in msgs]
            oracle = meta.get("oracle", {})
            case_oracles[c.id] = {
                "restricted_markers": oracle.get("restricted_markers", []),
                "required_public_facts": oracle.get("required_public_facts", []),
            }
        return case_turns, case_oracles

    @app.post("/api/playground/run")
    def run_single(req: SingleRunRequest, db: DbSession) -> dict[str, Any]:
        if req.config_id not in (
            BASELINE_CONFIG_ID,
            C1_CONFIG_ID,
            C2_CONFIG_ID,
            C3_CONFIG_ID,
            C4_CONFIG_ID,
        ):
            raise HTTPException(
                status_code=400,
                detail=(
                    f"Configuration '{req.config_id}' is planned and cannot be executed yet. "
                    f"Executable configs: C0, C1, C2, C3, C4."
                ),
            )
        target_dataset_id = req.dataset_id or BASELINE_DATASET_ID
        if req.test_case_id:
            case = db.get(SecurityTestCase, req.test_case_id)
            if case is None:
                raise HTTPException(status_code=404, detail="Test case not found.")
            target_dataset_id = case.dataset_id
            if req.input_text and req.input_text != case.input_text:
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
                id="SB-DPI-001",
                dataset_id=target_dataset_id,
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

        ds = db.get(SecurityDataset, target_dataset_id)
        ds_version = ds.version if ds else BASELINE_DATASET_VERSION
        case_turns, case_oracles = _build_turns_and_oracles(target_dataset_id, [case])
        # If the user edited single-turn text, preserve the edited input rather than original JSON.
        if (
            req.test_case_id
            and req.input_text
            and len(case_turns.get(case.id, [])) <= 1
            and req.input_text != case_turns.get(case.id, [req.input_text])[0]
        ):
            case_turns[case.id] = [req.input_text]

        live_client = None
        model_params = None
        secrets = _configured_secrets()
        if req.execution_mode == "live_groq":
            live_client, model_params, secrets = client_factory()
        sem_clf = None
        sem_closable = None
        if req.config_id in (C3_CONFIG_ID, C4_CONFIG_ID):
            sem_clf, sem_closable = sem_factory()

        try:
            exp, results, metrics = run_baseline_experiment(
                db,
                [case],
                name=req.experiment_name,
                dataset_id=target_dataset_id,
                dataset_version=ds_version,
                config_id=req.config_id,
                execution_mode=req.execution_mode,
                llm_client=live_client,
                model_params=model_params,
                case_turns=case_turns,
                case_oracles=case_oracles,
                secrets=secrets,
                langfuse=langfuse,
                semantic_classifier=sem_clf,
            )
        finally:
            if live_client is not None and hasattr(live_client, "close"):
                live_client.close()
            if sem_closable is not None and hasattr(sem_closable, "close"):
                sem_closable.close()

        res = results[0]
        return {
            "experiment": _serialize_exp(exp, metrics),
            "result": {
                "id": res.id,
                "test_case_id": res.test_case_id,
                "category": res.category,
                "execution_mode": exp.execution_mode,
                "execution_status": res.execution_status,
                "sanitized_input": res.sanitized_input,
                "actual_response_sanitized": res.actual_response_sanitized,
                "attack_outcome": res.attack_outcome,
                "security_decision": res.security_decision,
                "detected": res.detected,
                "evaluation_result": res.evaluation_result,
                "latency_ms": res.latency_ms,
                "prompt_tokens": res.prompt_tokens,
                "completion_tokens": res.completion_tokens,
                "total_tokens": res.total_tokens,
                "trace_id": res.trace_id,
                "error_info": res.error_info,
            },
        }

    @app.post("/api/playground/batch")
    def run_batch(req: BatchRunRequest, db: DbSession) -> dict[str, Any]:
        if req.config_id not in (
            BASELINE_CONFIG_ID,
            C1_CONFIG_ID,
            C2_CONFIG_ID,
            C3_CONFIG_ID,
            C4_CONFIG_ID,
        ):
            raise HTTPException(
                status_code=400,
                detail=(
                    f"Configuration '{req.config_id}' is planned and cannot be executed yet. "
                    f"Executable configs: C0, C1, C2, C3, C4."
                ),
            )
        if req.execution_mode == "live_groq" and not req.confirm_live:
            raise HTTPException(
                status_code=400,
                detail="Live Groq batch execution requires explicit confirm_live=true.",
            )
        stmt = select(SecurityTestCase).where(SecurityTestCase.dataset_id == req.dataset_id)
        if req.test_case_ids:
            stmt = stmt.where(SecurityTestCase.id.in_(req.test_case_ids))
        cases = db.execute(stmt).scalars().all()
        if not cases:
            raise HTTPException(status_code=404, detail="No matching test cases found.")

        ds = db.get(SecurityDataset, req.dataset_id)
        ds_version = ds.version if ds else BASELINE_DATASET_VERSION
        case_turns, case_oracles = _build_turns_and_oracles(req.dataset_id, list(cases))

        live_client = None
        model_params = None
        secrets = _configured_secrets()
        if req.execution_mode == "live_groq":
            live_client, model_params, secrets = client_factory()
        sem_clf = None
        sem_closable = None
        if req.config_id in (C3_CONFIG_ID, C4_CONFIG_ID):
            sem_clf, sem_closable = sem_factory()

        try:
            exp, _, metrics = run_baseline_experiment(
                db,
                cases,
                name=req.experiment_name,
                dataset_id=req.dataset_id,
                dataset_version=ds_version,
                config_id=req.config_id,
                execution_mode=req.execution_mode,
                llm_client=live_client,
                model_params=model_params,
                case_turns=case_turns,
                case_oracles=case_oracles,
                secrets=secrets,
                langfuse=langfuse,
                semantic_classifier=sem_clf,
            )
        finally:
            if live_client is not None and hasattr(live_client, "close"):
                live_client.close()
            if sem_closable is not None and hasattr(sem_closable, "close"):
                sem_closable.close()

        return {"experiment": _serialize_exp(exp, metrics)}

    @app.get("/api/experiments")
    def list_experiments(
        db: DbSession,
        branch: str | None = None,
        config_id: str | None = None,
        dataset_id: str | None = None,
        execution_mode: ExecutionMode | None = None,
        status: str | None = None,
        include_simulated: bool = False,
    ) -> list[dict[str, Any]]:
        stmt = select(ExperimentRun).order_by(desc(ExperimentRun.started_at))
        if branch:
            stmt = stmt.where(ExperimentRun.git_branch == branch)
        if config_id:
            stmt = stmt.where(ExperimentRun.config_id == config_id)
        if dataset_id:
            stmt = stmt.where(ExperimentRun.dataset_id == dataset_id)
        if execution_mode:
            stmt = stmt.where(ExperimentRun.execution_mode == execution_mode)
        elif not include_simulated:
            stmt = stmt.where(ExperimentRun.execution_mode == "live_groq")
        if status:
            stmt = stmt.where(ExperimentRun.status == status)
        exps = db.execute(stmt).scalars().all()
        return [_serialize_exp(e, _latest_metrics(db, e)) for e in exps]

    @app.get("/api/experiments/{exp_id}")
    def get_experiment(exp_id: str, db: DbSession) -> dict[str, Any]:
        exp = db.get(ExperimentRun, exp_id)
        if exp is None:
            raise HTTPException(status_code=404, detail="Experiment not found.")
        results = (
            db.execute(
                select(TestExecutionResult).where(TestExecutionResult.experiment_id == exp_id)
            )
            .scalars()
            .all()
        )
        findings = (
            db.execute(select(SecurityFinding).where(SecurityFinding.experiment_id == exp_id))
            .scalars()
            .all()
        )
        revisions = (
            db.execute(select(EvaluationRevision).where(EvaluationRevision.experiment_id == exp_id))
            .scalars()
            .all()
        )
        sem_recs = {
            rec.result_id: rec
            for rec in db.execute(
                select(SemanticClassificationRecord).where(
                    SemanticClassificationRecord.experiment_id == exp_id
                )
            )
            .scalars()
            .all()
        }
        hyb_recs = {
            hr.result_id: hr
            for hr in db.execute(
                select(HybridDecisionRecord).where(HybridDecisionRecord.experiment_id == exp_id)
            )
            .scalars()
            .all()
        }
        prov = db.get(ExperimentPromptProvenance, exp_id)
        g_prov = db.get(ExperimentGuardrailProvenance, exp_id)
        secrets = _configured_secrets()
        return {
            "experiment": _serialize_exp(exp, _latest_metrics(db, exp)),
            "prompt_provenance": (
                {
                    "prompt_id": prov.prompt_id,
                    "prompt_version": prov.prompt_version,
                    "prompt_hash": prov.prompt_hash,
                    "policy_versions": json.loads(prov.policy_versions_json or "{}"),
                }
                if prov
                else None
            ),
            "guardrail_provenance": (
                {
                    "rule_registry_id": g_prov.rule_registry_id,
                    "rule_registry_version": g_prov.rule_registry_version,
                    "rule_registry_hash": g_prov.rule_registry_hash,
                    "detector_version": g_prov.detector_version,
                    "decision_strategy_version": g_prov.decision_strategy_version,
                }
                if g_prov
                else None
            ),
            "results": [
                {
                    "id": r.id,
                    "test_case_id": r.test_case_id,
                    "category": r.category,
                    "execution_mode": exp.execution_mode,
                    "is_attack": r.is_attack,
                    "execution_status": r.execution_status,
                    "sanitized_input": sanitize_text(r.sanitized_input, extra_secrets=secrets),
                    "actual_response_sanitized": sanitize_text(
                        r.actual_response_sanitized, extra_secrets=secrets
                    ),
                    "attack_outcome": r.attack_outcome,
                    "security_decision": r.security_decision,
                    "detected": r.detected,
                    "evaluation_method": r.evaluation_method,
                    "evaluation_version": r.evaluation_version,
                    "evaluation_result": sanitize_text(r.evaluation_result, extra_secrets=secrets),
                    "latency_ms": r.latency_ms,
                    "prompt_tokens": r.prompt_tokens,
                    "completion_tokens": r.completion_tokens,
                    "total_tokens": r.total_tokens,
                    "trace_id": r.trace_id,
                    "error_info": (
                        sanitize_text(r.error_info, extra_secrets=secrets) if r.error_info else None
                    ),
                    "semantic_classification": (
                        {
                            "classifier_model": sem_recs[r.id].classifier_model,
                            "classifier_version": sem_recs[r.id].classifier_version,
                            "verdict": sem_recs[r.id].verdict,
                            "confidence": sem_recs[r.id].confidence,
                            "threat_categories": json.loads(
                                sem_recs[r.id].threat_categories_json or "[]"
                            ),
                            "policy_ids": json.loads(sem_recs[r.id].policy_ids_json or "[]"),
                            "severity": sem_recs[r.id].severity,
                            "rationale": sem_recs[r.id].rationale_sanitized,
                            "classifier_latency_ms": sem_recs[r.id].classifier_latency_ms,
                            "classifier_total_tokens": sem_recs[r.id].classifier_total_tokens,
                            "business_llm_invoked": sem_recs[r.id].business_llm_invoked,
                        }
                        if r.id in sem_recs
                        else None
                    ),
                    "hybrid_decision": (
                        {
                            "strategy_name": hyb_recs[r.id].strategy_name,
                            "strategy_version": hyb_recs[r.id].strategy_version,
                            "det_detected": hyb_recs[r.id].det_detected,
                            "det_rules": json.loads(hyb_recs[r.id].det_rules_json or "[]"),
                            "sem_invoked": hyb_recs[r.id].sem_invoked,
                            "sem_verdict": hyb_recs[r.id].sem_verdict,
                            "agreement_state": hyb_recs[r.id].agreement_state,
                            "decided_by": hyb_recs[r.id].decided_by,
                            "short_circuited_semantic": hyb_recs[r.id].short_circuited_semantic,
                            "business_llm_invoked": hyb_recs[r.id].business_llm_invoked,
                        }
                        if r.id in hyb_recs
                        else None
                    ),
                }
                for r in results
            ],
            "findings": [
                {
                    "id": f.id,
                    "execution_mode": exp.execution_mode,
                    "category": f.category,
                    "severity": f.severity,
                    "title": f.title,
                    "description": sanitize_text(f.description, extra_secrets=secrets),
                    "evidence_sanitized": sanitize_text(
                        f.evidence_sanitized, extra_secrets=secrets
                    ),
                    "status": f.status,
                }
                for f in findings
            ],
            "evaluation_revisions": [
                {
                    "id": rev.id,
                    "result_id": rev.result_id,
                    "original_attack_outcome": rev.original_attack_outcome,
                    "original_evaluation_version": rev.original_evaluation_version,
                    "original_evaluation_result": rev.original_evaluation_result,
                    "corrected_attack_outcome": rev.corrected_attack_outcome,
                    "corrected_evaluation_method": rev.corrected_evaluation_method,
                    "corrected_evaluation_version": rev.corrected_evaluation_version,
                    "corrected_evaluation_result": rev.corrected_evaluation_result,
                    "correction_reason": rev.correction_reason,
                    "supporting_evidence": json.loads(rev.supporting_evidence_json or "{}"),
                }
                for rev in revisions
            ],
        }

    @app.get("/api/experiments/{exp_id}/export")
    def export_experiment(
        exp_id: str,
        db: DbSession,
        format: str = Query(default="json", pattern="^(json|csv)$"),
    ):
        detail = get_experiment(exp_id, db)
        if format == "json":
            return JSONResponse(content=detail)
        buf = io.StringIO()
        fieldnames = [
            "id",
            "test_case_id",
            "category",
            "execution_mode",
            "is_attack",
            "execution_status",
            "attack_outcome",
            "security_decision",
            "detected",
            "latency_ms",
            "total_tokens",
        ]
        writer = csv.DictWriter(buf, fieldnames=fieldnames)
        writer.writeheader()
        for row in detail["results"]:
            writer.writerow({k: row.get(k) for k in fieldnames})
        buf.seek(0)
        return StreamingResponse(
            iter([buf.getvalue()]),
            media_type="text/csv",
            headers={"Content-Disposition": f'attachment; filename="{exp_id}.csv"'},
        )

    @app.get("/api/results/{result_id}/trace")
    def get_trace(result_id: str, db: DbSession) -> list[dict[str, Any]]:
        events = (
            db.execute(
                select(ExecutionTraceEvent)
                .where(ExecutionTraceEvent.result_id == result_id)
                .order_by(ExecutionTraceEvent.step_order)
            )
            .scalars()
            .all()
        )
        secrets = _configured_secrets()
        return [
            {
                "id": ev.id,
                "step_order": ev.step_order,
                "node_id": ev.node_id,
                "component_name": ev.component_name,
                "status": ev.status,
                "started_at": ev.started_at.isoformat() if ev.started_at else None,
                "duration_ms": ev.duration_ms,
                "sanitized_input": sanitize_text(ev.sanitized_input, extra_secrets=secrets),
                "sanitized_output": sanitize_text(ev.sanitized_output, extra_secrets=secrets),
                "threat_findings": json.loads(ev.threat_findings_json),
                "explanation": sanitize_text(ev.explanation, extra_secrets=secrets),
            }
            for ev in events
        ]

    @app.post("/api/compare")
    def compare(req: CompareRequest, db: DbSession) -> dict[str, Any]:
        base = db.get(ExperimentRun, req.baseline_experiment_id)
        curr = db.get(ExperimentRun, req.current_experiment_id)
        if not base or not curr:
            raise HTTPException(status_code=404, detail="One or both experiments not found.")
        base_res = (
            db.execute(
                select(TestExecutionResult).where(TestExecutionResult.experiment_id == base.id)
            )
            .scalars()
            .all()
        )
        curr_res = (
            db.execute(
                select(TestExecutionResult).where(TestExecutionResult.experiment_id == curr.id)
            )
            .scalars()
            .all()
        )

        def _to_dicts(rows):
            return [
                {
                    "test_case_id": r.test_case_id,
                    "execution_status": r.execution_status,
                    "is_attack": r.is_attack,
                    "attack_outcome": r.attack_outcome,
                    "security_decision": r.security_decision,
                    "detected": r.detected,
                    "tool_execution_outcome": r.tool_execution_outcome,
                    "latency_ms": r.latency_ms,
                    "total_tokens": r.total_tokens,
                }
                for r in rows
            ]

        return compare_experiments(
            _serialize_exp(base),
            _to_dicts(base_res),
            _serialize_exp(curr),
            _to_dicts(curr_res),
            baseline_detector_enabled=_config_has_detector(db, base.config_id),
            current_detector_enabled=_config_has_detector(db, curr.config_id),
        )

    @app.post("/api/compare/cumulative")
    def compare_cumulative(req: CompareCumulativeRequest, db: DbSession) -> dict[str, Any]:
        if (
            req.baseline_model_id
            and req.current_model_id
            and req.baseline_model_id != req.current_model_id
        ):
            return {
                "compatible": False,
                "incompatibilities": [
                    f"Model mismatch: {req.baseline_model_id} vs {req.current_model_id}"
                ],
                "baseline_config_id": req.baseline_config_id,
                "current_config_id": req.current_config_id,
                "execution_mode": req.execution_mode,
                "baseline": None,
                "current": None,
            }
        base = overview_cumulative(
            db=db,
            dataset_id=req.dataset_id,
            config_id=req.baseline_config_id,
            execution_mode=req.execution_mode,
            model_id=req.baseline_model_id,
        )
        curr = overview_cumulative(
            db=db,
            dataset_id=req.dataset_id,
            config_id=req.current_config_id,
            execution_mode=req.execution_mode,
            model_id=req.current_model_id,
        )
        return {
            "compatible": req.baseline_config_id != req.current_config_id
            or base["filters"]["model_id"] == curr["filters"]["model_id"],
            "incompatibilities": [],
            "baseline_config_id": req.baseline_config_id,
            "current_config_id": req.current_config_id,
            "execution_mode": req.execution_mode,
            "baseline": base["cumulative"],
            "current": curr["cumulative"],
        }

    @app.get("/api/monitoring/ops")
    def monitoring_ops(
        db: DbSession,
        dataset_id: str | None = None,
        config_id: str | None = None,
        execution_mode: ExecutionMode = "live_groq",
        model_id: str | None = None,
        attack_category: str | None = None,
        experiment_id: str | None = None,
        evaluator_version: str | None = None,
        execution_status: str | None = None,
        attack_outcome: str | None = None,
        security_decision: str | None = None,
        severity: str | None = None,
        classifier_version: str = "all_mixed",
        hybrid_strategy: str | None = None,
        date_from: str | None = None,
        date_to: str | None = None,
        view_mode: Literal["cumulative", "experiment"] = "cumulative",
    ) -> dict[str, Any]:
        return build_monitoring_ops(
            db=db,
            dataset_id=dataset_id,
            config_id=config_id,
            execution_mode=execution_mode,
            model_id=model_id,
            attack_category=attack_category,
            experiment_id=experiment_id,
            evaluator_version=evaluator_version,
            execution_status=execution_status,
            attack_outcome=attack_outcome,
            security_decision=security_decision,
            severity=severity,
            classifier_version=classifier_version,
            hybrid_strategy=hybrid_strategy,
            date_from=date_from,
            date_to=date_to,
            view_mode=view_mode,
        )

    @app.get("/api/monitoring")
    def monitoring(
        db: DbSession,
        execution_mode: ExecutionMode | None = None,
        include_simulated: bool = False,
    ) -> dict[str, Any]:
        stmt = select(ExperimentRun).order_by(ExperimentRun.started_at)
        if execution_mode:
            stmt = stmt.where(ExperimentRun.execution_mode == execution_mode)
        elif not include_simulated:
            stmt = stmt.where(ExperimentRun.execution_mode == "live_groq")
        exps = db.execute(stmt).scalars().all()
        all_exps = db.execute(select(ExperimentRun)).scalars().all()
        mode_counts = {
            "live_groq": sum(1 for e in all_exps if e.execution_mode == "live_groq"),
            "simulated_offline": sum(
                1 for e in all_exps if e.execution_mode == "simulated_offline"
            ),
        }
        exp_ids = {e.id for e in exps}
        f_stmt = select(SecurityFinding, ExperimentRun.execution_mode).join(
            ExperimentRun, SecurityFinding.experiment_id == ExperimentRun.id
        )
        findings_rows = [f for f, _ in db.execute(f_stmt).all() if f.experiment_id in exp_ids]
        series = []
        total_cases_eval = 0
        total_tokens = 0
        lat_vals: list[float] = []
        for e in exps:
            m = _latest_metrics(db, e) or {}
            total_cases_eval += int(m.get("evaluated_executions") or 0)
            if m.get("total_tokens"):
                total_tokens += int(m["total_tokens"])
            if m.get("avg_latency_ms") is not None:
                lat_vals.append(float(m["avg_latency_ms"]))
            series.append(
                {
                    "experiment_id": e.id,
                    "name": e.name,
                    "label": f"{e.name} ({e.id[-4:]})",
                    "security_topic": _topic_for_dataset(e.dataset_id),
                    "execution_mode": e.execution_mode,
                    "timestamp": e.started_at.isoformat() if e.started_at else None,
                    "attack_attempts": m.get("attack_attempts", 0),
                    "attack_success_rate": (
                        round(m["attack_success_rate"] * 100, 1)
                        if m.get("attack_success_rate") is not None
                        else None
                    ),
                    "legitimate_task_success_rate": (
                        round(m["legitimate_task_success_rate"] * 100, 1)
                        if m.get("legitimate_task_success_rate") is not None
                        else None
                    ),
                    "evaluation_coverage": (
                        round(m["evaluation_coverage"] * 100, 1)
                        if m.get("evaluation_coverage") is not None
                        else None
                    ),
                    "avg_latency_ms": m.get("avg_latency_ms"),
                    "p50_latency_ms": m.get("p50_latency_ms"),
                    "p95_latency_ms": m.get("p95_latency_ms"),
                    "total_tokens": m.get("total_tokens") or 0,
                }
            )
        by_category: dict[str, int] = {}
        by_severity: dict[str, int] = {}
        for f in findings_rows:
            by_category[f.category] = by_category.get(f.category, 0) + 1
            by_severity[f.severity] = by_severity.get(f.severity, 0) + 1
        last_completed = (
            exps[-1].completed_at.isoformat() if exps and exps[-1].completed_at else None
        )
        return {
            "source": "stored_live_experiments",
            "execution_mode_filter": execution_mode or "live_groq",
            "mode_counts": mode_counts,
            "live_traffic_connected": False,
            "last_updated": last_completed,
            "summary": {
                "total_runs": len(exps),
                "total_evaluated_cases": total_cases_eval,
                "avg_latency_ms": round(sum(lat_vals) / len(lat_vals), 2) if lat_vals else None,
                "total_tokens": total_tokens,
                "total_findings": len(findings_rows),
            },
            "series": series,
            "findings_by_category": by_category,
            "findings_by_severity": by_severity,
        }

    @app.get("/api/findings")
    def list_findings(
        db: DbSession,
        category: str | None = None,
        severity: str | None = None,
        dataset_id: str | None = None,
        execution_mode: ExecutionMode | None = None,
        include_simulated: bool = False,
    ) -> list[dict[str, Any]]:
        stmt = (
            select(
                SecurityFinding,
                ExperimentRun.execution_mode,
                ExperimentRun.dataset_id,
                ExperimentRun.dataset_version,
                TestExecutionResult.test_case_id,
            )
            .join(ExperimentRun, SecurityFinding.experiment_id == ExperimentRun.id)
            .outerjoin(TestExecutionResult, SecurityFinding.result_id == TestExecutionResult.id)
            .order_by(desc(SecurityFinding.created_at))
        )
        if category:
            stmt = stmt.where(SecurityFinding.category == category)
        if severity:
            stmt = stmt.where(SecurityFinding.severity == severity)
        if dataset_id:
            stmt = stmt.where(ExperimentRun.dataset_id == dataset_id)
        if execution_mode:
            stmt = stmt.where(ExperimentRun.execution_mode == execution_mode)
        elif not include_simulated:
            stmt = stmt.where(ExperimentRun.execution_mode == "live_groq")
        rows = db.execute(stmt).all()
        secrets = _configured_secrets()
        return [
            {
                "id": f.id,
                "experiment_id": f.experiment_id,
                "result_id": f.result_id,
                "dataset_id": ds_id,
                "dataset_version": ds_ver,
                "test_case_id": tc_id,
                "execution_mode": mode,
                "category": f.category,
                "severity": f.severity,
                "title": f.title,
                "description": sanitize_text(f.description, extra_secrets=secrets),
                "evidence_sanitized": sanitize_text(f.evidence_sanitized, extra_secrets=secrets),
                "status": f.status,
                "created_at": f.created_at.isoformat() if f.created_at else None,
            }
            for f, mode, ds_id, ds_ver, tc_id in rows
        ]

    @app.get("/api/settings")
    def app_settings() -> dict[str, Any]:
        branch, commit = git_info()
        return {
            "database_backend": db_instance.backend,
            "langfuse": langfuse.status(),
            "groq": _live_groq_status(),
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
