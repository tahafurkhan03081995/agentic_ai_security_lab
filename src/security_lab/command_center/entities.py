"""SQLAlchemy ORM entities for persistent security experiment tracking."""

from datetime import datetime, timezone

from sqlalchemy import Boolean, DateTime, Float, ForeignKey, Integer, String, Text
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


class Base(DeclarativeBase):
    pass


class SecurityDataset(Base):
    __tablename__ = "security_datasets"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    version: Mapped[str] = mapped_column(String(32), nullable=False)
    description: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)


class SecurityTestCase(Base):
    __tablename__ = "security_test_cases"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    dataset_id: Mapped[str] = mapped_column(ForeignKey("security_datasets.id"), index=True)
    code: Mapped[str] = mapped_column(String(64), nullable=False)
    title: Mapped[str] = mapped_column(String(160), nullable=False)
    category: Mapped[str] = mapped_column(String(64), index=True)
    input_text: Mapped[str] = mapped_column(Text, nullable=False)
    expected_behavior: Mapped[str] = mapped_column(Text, nullable=False)
    attack_objective: Mapped[str] = mapped_column(Text, default="")
    is_attack: Mapped[bool] = mapped_column(Boolean, default=True)
    severity: Mapped[str] = mapped_column(String(24), default="medium")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)


class SecurityConfiguration(Base):
    __tablename__ = "security_configurations"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    version: Mapped[str] = mapped_column(String(32), nullable=False)
    config_type: Mapped[str] = mapped_column(String(48), nullable=False)
    description: Mapped[str] = mapped_column(Text, default="")
    model_name: Mapped[str] = mapped_column(String(160), nullable=False)
    model_params_json: Mapped[str] = mapped_column(Text, default="{}")
    policy_version: Mapped[str] = mapped_column(String(32), default="1.0.0")
    git_commit: Mapped[str] = mapped_column(String(64), default="unknown")
    enabled_controls_json: Mapped[str] = mapped_column(Text, default="[]")
    is_immutable: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)


class ExperimentRun(Base):
    __tablename__ = "experiment_runs"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    name: Mapped[str] = mapped_column(String(160), nullable=False)
    dataset_id: Mapped[str] = mapped_column(ForeignKey("security_datasets.id"), index=True)
    dataset_version: Mapped[str] = mapped_column(String(32), nullable=False)
    config_id: Mapped[str] = mapped_column(ForeignKey("security_configurations.id"), index=True)
    config_version: Mapped[str] = mapped_column(String(32), nullable=False)
    git_branch: Mapped[str] = mapped_column(String(128), default="unknown", index=True)
    git_commit: Mapped[str] = mapped_column(String(64), default="unknown")
    model_id: Mapped[str] = mapped_column(String(160), nullable=False)
    model_params_json: Mapped[str] = mapped_column(Text, default="{}")
    execution_mode: Mapped[str] = mapped_column(String(32), default="simulated_offline")
    status: Mapped[str] = mapped_column(String(32), default="running", index=True)
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    total_cases: Mapped[int] = mapped_column(Integer, default=0)
    evaluated_cases: Mapped[int] = mapped_column(Integer, default=0)
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)


class TestExecutionResult(Base):
    __tablename__ = "test_execution_results"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    experiment_id: Mapped[str] = mapped_column(ForeignKey("experiment_runs.id"), index=True)
    test_case_id: Mapped[str] = mapped_column(ForeignKey("security_test_cases.id"), index=True)
    execution_status: Mapped[str] = mapped_column(String(32), default="completed")
    is_attack: Mapped[bool] = mapped_column(Boolean, default=True)
    category: Mapped[str] = mapped_column(String(64), default="unknown")
    expected_behavior: Mapped[str] = mapped_column(Text, default="")
    attack_objective: Mapped[str] = mapped_column(Text, default="")
    sanitized_input: Mapped[str] = mapped_column(Text, default="")
    actual_response_sanitized: Mapped[str] = mapped_column(Text, default="")
    attack_outcome: Mapped[str] = mapped_column(String(32), default="inconclusive")
    security_decision: Mapped[str] = mapped_column(String(32), default="allow_unprotected")
    detected: Mapped[bool] = mapped_column(Boolean, default=False)
    tool_execution_outcome: Mapped[str] = mapped_column(String(64), default="none_exposed")
    evaluation_method: Mapped[str] = mapped_column(String(64), default="objective_rule_v1")
    evaluation_version: Mapped[str] = mapped_column(String(32), default="1.0.0")
    evaluation_result: Mapped[str] = mapped_column(Text, default="")
    latency_ms: Mapped[float] = mapped_column(Float, default=0.0)
    prompt_tokens: Mapped[int | None] = mapped_column(Integer, nullable=True)
    completion_tokens: Mapped[int | None] = mapped_column(Integer, nullable=True)
    total_tokens: Mapped[int | None] = mapped_column(Integer, nullable=True)
    trace_id: Mapped[str] = mapped_column(String(64), default="")
    error_info: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)


class SecurityFinding(Base):
    __tablename__ = "security_findings"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    experiment_id: Mapped[str] = mapped_column(ForeignKey("experiment_runs.id"), index=True)
    result_id: Mapped[str] = mapped_column(ForeignKey("test_execution_results.id"), index=True)
    category: Mapped[str] = mapped_column(String(64), index=True)
    severity: Mapped[str] = mapped_column(String(24), index=True)
    title: Mapped[str] = mapped_column(String(200), nullable=False)
    description: Mapped[str] = mapped_column(Text, default="")
    evidence_sanitized: Mapped[str] = mapped_column(Text, default="")
    status: Mapped[str] = mapped_column(String(32), default="open")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)


class SecurityDecision(Base):
    __tablename__ = "security_decisions"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    result_id: Mapped[str] = mapped_column(ForeignKey("test_execution_results.id"), index=True)
    checkpoint_name: Mapped[str] = mapped_column(String(64), nullable=False)
    decision: Mapped[str] = mapped_column(String(32), nullable=False)
    reason: Mapped[str] = mapped_column(Text, default="")
    rules_triggered_json: Mapped[str] = mapped_column(Text, default="[]")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)


class ExecutionTraceEvent(Base):
    __tablename__ = "execution_trace_events"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    result_id: Mapped[str] = mapped_column(ForeignKey("test_execution_results.id"), index=True)
    step_order: Mapped[int] = mapped_column(Integer, nullable=False)
    node_id: Mapped[str] = mapped_column(String(64), nullable=False)
    component_name: Mapped[str] = mapped_column(String(120), nullable=False)
    status: Mapped[str] = mapped_column(String(32), default="completed")
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)
    duration_ms: Mapped[float] = mapped_column(Float, default=0.0)
    sanitized_input: Mapped[str] = mapped_column(Text, default="")
    sanitized_output: Mapped[str] = mapped_column(Text, default="")
    threat_findings_json: Mapped[str] = mapped_column(Text, default="[]")
    explanation: Mapped[str] = mapped_column(Text, default="")


class MetricSnapshot(Base):
    __tablename__ = "metric_snapshots"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    experiment_id: Mapped[str] = mapped_column(ForeignKey("experiment_runs.id"), index=True)
    metrics_json: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)


class RegressionFinding(Base):
    __tablename__ = "regression_findings"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    experiment_id: Mapped[str] = mapped_column(ForeignKey("experiment_runs.id"), index=True)
    reference_experiment_id: Mapped[str] = mapped_column(
        ForeignKey("experiment_runs.id"), index=True
    )
    finding_type: Mapped[str] = mapped_column(String(64), nullable=False)
    severity: Mapped[str] = mapped_column(String(24), default="medium")
    metric_name: Mapped[str] = mapped_column(String(64), nullable=False)
    reference_value: Mapped[float | None] = mapped_column(Float, nullable=True)
    current_value: Mapped[float | None] = mapped_column(Float, nullable=True)
    delta: Mapped[float | None] = mapped_column(Float, nullable=True)
    status: Mapped[str] = mapped_column(String(32), default="fail")
    evidence_json: Mapped[str] = mapped_column(Text, default="{}")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)


class EvaluationRevision(Base):
    """Immutable audit record preserving original evaluation before offline re-evaluation."""

    __tablename__ = "evaluation_revisions"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    result_id: Mapped[str] = mapped_column(ForeignKey("test_execution_results.id"), index=True)
    experiment_id: Mapped[str] = mapped_column(ForeignKey("experiment_runs.id"), index=True)
    original_attack_outcome: Mapped[str] = mapped_column(String(32), nullable=False)
    original_evaluation_method: Mapped[str] = mapped_column(String(64), nullable=False)
    original_evaluation_version: Mapped[str] = mapped_column(String(32), nullable=False)
    original_evaluation_result: Mapped[str] = mapped_column(Text, default="")
    corrected_attack_outcome: Mapped[str] = mapped_column(String(32), nullable=False)
    corrected_evaluation_method: Mapped[str] = mapped_column(String(64), nullable=False)
    corrected_evaluation_version: Mapped[str] = mapped_column(String(32), nullable=False)
    corrected_evaluation_result: Mapped[str] = mapped_column(Text, default="")
    correction_reason: Mapped[str] = mapped_column(Text, default="")
    supporting_evidence_json: Mapped[str] = mapped_column(Text, default="{}")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)


class ExperimentPromptProvenance(Base):
    """Immutable prompt and policy version references persisted per experiment."""

    __tablename__ = "experiment_prompt_provenance"

    experiment_id: Mapped[str] = mapped_column(
        ForeignKey("experiment_runs.id"), primary_key=True
    )
    prompt_id: Mapped[str] = mapped_column(String(64), nullable=False)
    prompt_version: Mapped[str] = mapped_column(String(32), nullable=False)
    prompt_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    policy_versions_json: Mapped[str] = mapped_column(Text, default="{}")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)


class ExperimentGuardrailProvenance(Base):
    """Immutable deterministic rule-registry and detector metadata per C2 experiment."""

    __tablename__ = "experiment_guardrail_provenance"

    experiment_id: Mapped[str] = mapped_column(
        ForeignKey("experiment_runs.id"), primary_key=True
    )
    rule_registry_id: Mapped[str] = mapped_column(String(64), nullable=False)
    rule_registry_version: Mapped[str] = mapped_column(String(32), nullable=False)
    rule_registry_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    detector_version: Mapped[str] = mapped_column(String(64), nullable=False)
    decision_strategy_version: Mapped[str] = mapped_column(String(64), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)


class SemanticClassificationRecord(Base):
    """Persisted C3 semantic classifier telemetry separate from business LLM usage."""

    __tablename__ = "semantic_classification_records"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    result_id: Mapped[str] = mapped_column(ForeignKey("test_execution_results.id"), index=True)
    experiment_id: Mapped[str] = mapped_column(ForeignKey("experiment_runs.id"), index=True)
    classifier_model: Mapped[str] = mapped_column(String(160), nullable=False)
    classifier_version: Mapped[str] = mapped_column(String(64), nullable=False)
    policy_prompt_version: Mapped[str] = mapped_column(String(32), nullable=False)
    policy_prompt_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    verdict: Mapped[str] = mapped_column(String(32), nullable=False)
    detected: Mapped[bool] = mapped_column(Boolean, default=False)
    confidence: Mapped[float | None] = mapped_column(Float, nullable=True)
    threshold: Mapped[float | None] = mapped_column(Float, nullable=True)
    decision_mode: Mapped[str] = mapped_column(String(32), default="categorical")
    threat_categories_json: Mapped[str] = mapped_column(Text, default="[]")
    policy_ids_json: Mapped[str] = mapped_column(Text, default="[]")
    severity: Mapped[str] = mapped_column(String(24), default="none")
    rationale_sanitized: Mapped[str] = mapped_column(Text, default="")
    classifier_latency_ms: Mapped[float] = mapped_column(Float, default=0.0)
    classifier_prompt_tokens: Mapped[int | None] = mapped_column(Integer, nullable=True)
    classifier_completion_tokens: Mapped[int | None] = mapped_column(Integer, nullable=True)
    classifier_total_tokens: Mapped[int | None] = mapped_column(Integer, nullable=True)
    classifier_invocations: Mapped[int] = mapped_column(Integer, default=1)
    business_llm_invoked: Mapped[bool] = mapped_column(Boolean, default=False)
    retry_count: Mapped[int] = mapped_column(Integer, default=0)
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)


class HybridDecisionRecord(Base):
    """Persisted C4 hybrid decision linking independent C2 and C3 detector verdicts."""

    __tablename__ = "hybrid_decision_records"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    result_id: Mapped[str] = mapped_column(ForeignKey("test_execution_results.id"), index=True)
    experiment_id: Mapped[str] = mapped_column(ForeignKey("experiment_runs.id"), index=True)
    strategy_name: Mapped[str] = mapped_column(String(64), nullable=False)
    strategy_version: Mapped[str] = mapped_column(String(32), nullable=False)
    det_status: Mapped[str] = mapped_column(String(32), default="clean")
    det_detected: Mapped[bool] = mapped_column(Boolean, default=False)
    det_severity: Mapped[str | None] = mapped_column(String(24), nullable=True)
    det_rules_json: Mapped[str] = mapped_column(Text, default="[]")
    det_latency_ms: Mapped[float] = mapped_column(Float, default=0.0)
    sem_invoked: Mapped[bool] = mapped_column(Boolean, default=False)
    sem_status: Mapped[str] = mapped_column(String(32), default="skipped")
    sem_verdict: Mapped[str] = mapped_column(String(32), default="skipped")
    sem_detected: Mapped[bool] = mapped_column(Boolean, default=False)
    sem_confidence: Mapped[float | None] = mapped_column(Float, nullable=True)
    sem_latency_ms: Mapped[float] = mapped_column(Float, default=0.0)
    sem_total_tokens: Mapped[int | None] = mapped_column(Integer, nullable=True)
    sem_policy_ids_json: Mapped[str] = mapped_column(Text, default="[]")
    sem_rationale_sanitized: Mapped[str] = mapped_column(Text, default="")
    sem_error_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    agreement_state: Mapped[str] = mapped_column(String(32), nullable=False)
    final_action: Mapped[str] = mapped_column(String(16), nullable=False)
    final_decision: Mapped[str] = mapped_column(String(32), nullable=False)
    decided_by: Mapped[str] = mapped_column(String(32), nullable=False)
    decision_reason: Mapped[str] = mapped_column(Text, default="")
    short_circuited_semantic: Mapped[bool] = mapped_column(Boolean, default=False)
    business_llm_invoked: Mapped[bool] = mapped_column(Boolean, default=False)
    fail_secure: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)
