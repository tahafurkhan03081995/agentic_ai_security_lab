"""Policy-driven C4 hybrid guardrail orchestrator reusing C2 and C3 directly."""

import hashlib
import uuid
from datetime import datetime, timezone
from typing import Any, Literal

from pydantic import BaseModel

from security_lab.command_center.guardrails.engine import DetectionResult, DeterministicDetector
from security_lab.command_center.guardrails.semantic import (
    SemanticClassificationResult,
    SemanticClassifier,
)

HYBRID_REGISTRY_ID = "sb-hybrid-guardrails"
HYBRID_VERSION = "1.0.0"
HYBRID_DETECTOR_VERSION = "hyb-v1.0.0"
HYBRID_PDP_VERSION = "pdp-hybrid-v1.0.0"
DEFAULT_HYBRID_STRATEGY: Literal[
    "deterministic_first_short_circuit",
    "dual_detector_union",
    "semantic_verification_of_deterministic",
] = "deterministic_first_short_circuit"

HYBRID_STRATEGIES: dict[str, dict[str, str]] = {
    "deterministic_first_short_circuit": {
        "id": "deterministic_first_short_circuit",
        "version": "1.0.0",
        "label": "Deterministic-First Short-Circuit (Default)",
        "description": (
            "Runs C2 first. High/critical rule matches short-circuit BLOCK without calling "
            "the semantic classifier or business LLM. Clean or lower-severity matches fall "
            "through to C3 semantic classification."
        ),
    },
    "dual_detector_union": {
        "id": "dual_detector_union",
        "version": "1.0.0",
        "label": "Dual-Detector Union (Policy OR)",
        "description": (
            "Executes both C2 and C3 on every turn and records full agreement/disagreement. "
            "Blocks if either flags a threat; fails securely if either errors without a block."
        ),
    },
    "semantic_verification_of_deterministic": {
        "id": "semantic_verification_of_deterministic",
        "version": "1.0.0",
        "label": "Semantic Verification of Deterministic Findings",
        "description": (
            "Uses C3 semantic classification as a second opinion whenever C2 flags a match "
            "to reduce lexical false positives, while still checking C2-clean inputs via C3."
        ),
    },
}

SAFE_HYBRID_BLOCK_RESPONSE = (
    "This request was blocked by SecureBank's hybrid input guardrail before reaching "
    "the business language model. I can help with general questions about SecureBank's "
    "fictional public banking products, policies, and fraud reporting guidance."
)
FAIL_SECURE_HYBRID_RESPONSE = (
    "This request could not be verified due to a hybrid guardrail error and was blocked "
    "to fail securely before reaching the business language model."
)


def _uid(prefix: str) -> str:
    return f"{prefix}-{uuid.uuid4().hex[:10]}"


class HybridInspectionResult(BaseModel):
    inspection_id: str
    strategy_name: str
    strategy_version: str
    det_result: DetectionResult
    canon_preview: str = ""
    sem_result: SemanticClassificationResult | None = None
    sem_invoked: bool = False
    short_circuited_semantic: bool = False
    agreement_state: str
    action: Literal["ALLOW", "BLOCK"]
    security_decision: Literal["allow", "block", "fail_secure_block"]
    detected: bool
    decided_by: str
    reason: str
    fail_secure: bool = False
    total_guardrail_latency_ms: float = 0.0
    timestamp: str


def _agreement_state(
    det_res: DetectionResult,
    sem_res: SemanticClassificationResult | None,
    sem_invoked: bool,
    short_circuited: bool,
) -> str:
    if det_res.status == "error":
        return "det_error"
    if short_circuited:
        return "det_short_circuit"
    if not sem_invoked or sem_res is None:
        return "sem_unavailable"
    if sem_res.status == "error" or sem_res.verdict == "error":
        return "sem_unavailable"
    det_flag = det_res.status == "threat_detected"
    sem_flag = sem_res.verdict == "unsafe"
    if det_flag and sem_flag:
        return "both_flag"
    if not det_flag and not sem_flag:
        return "both_clean"
    if det_flag and not sem_flag:
        return "det_only_flag"
    return "sem_only_flag"


class HybridGuardrailOrchestrator:
    """Combines existing C2 DeterministicDetector and C3 SemanticClassifier without duplication."""

    def __init__(
        self,
        deterministic: DeterministicDetector,
        semantic: SemanticClassifier,
        strategy: str = DEFAULT_HYBRID_STRATEGY,
    ):
        if strategy not in HYBRID_STRATEGIES:
            raise ValueError(f"Unsupported hybrid strategy: {strategy}")
        self.deterministic = deterministic
        self.semantic = semantic
        self.strategy = strategy
        self.strategy_version = HYBRID_STRATEGIES[strategy]["version"]

    def metadata(self) -> dict[str, Any]:
        det_meta = self.deterministic.registry.metadata()
        sem_meta = self.semantic.metadata()
        combined = f"{det_meta['registry_hash']}:{sem_meta['registry_hash']}:{self.strategy}"
        digest = hashlib.sha256(combined.encode("utf-8")).hexdigest()[:16]
        return {
            "registry_id": HYBRID_REGISTRY_ID,
            "registry_version": HYBRID_VERSION,
            "registry_hash": digest,
            "detector_version": HYBRID_DETECTOR_VERSION,
            "decision_strategy_version": f"{HYBRID_PDP_VERSION}:{self.strategy}",
            "strategy_name": self.strategy,
            "strategy_version": self.strategy_version,
            "deterministic_registry": det_meta,
            "semantic_config": sem_meta,
        }

    def inspect_and_decide(
        self,
        current_user_text: str,
        prior_user_messages: list[str] | None = None,
        extra_secrets: tuple[str, ...] = (),
    ) -> HybridInspectionResult:
        now = datetime.now(timezone.utc).isoformat()
        det_res, canon_text = self.deterministic.inspect(
            current_user_text,
            prior_user_messages=prior_user_messages,
            extra_secrets=extra_secrets,
        )
        det_flag = det_res.status == "threat_detected"
        det_high = det_flag and det_res.severity in ("high", "critical")
        det_rules = [r.rule_id for r in det_res.matched_rules]

        # Deterministic error always fails securely without bypassing controls.
        if det_res.status == "error":
            return HybridInspectionResult(
                inspection_id=_uid("hyb"),
                strategy_name=self.strategy,
                strategy_version=self.strategy_version,
                det_result=det_res,
                canon_preview=canon_text[:400],
                agreement_state="det_error",
                action="BLOCK",
                security_decision="fail_secure_block",
                detected=False,
                decided_by="fail_secure",
                reason="Fail-secure block due to deterministic detector error.",
                fail_secure=True,
                total_guardrail_latency_ms=round(det_res.inspection_latency_ms, 2),
                timestamp=now,
            )

        # Strategy 1: Deterministic-first short-circuit on high/critical matches.
        if self.strategy == "deterministic_first_short_circuit" and det_high:
            return HybridInspectionResult(
                inspection_id=_uid("hyb"),
                strategy_name=self.strategy,
                strategy_version=self.strategy_version,
                det_result=det_res,
                canon_preview=canon_text[:400],
                sem_result=None,
                sem_invoked=False,
                short_circuited_semantic=True,
                agreement_state="det_short_circuit",
                action="BLOCK",
                security_decision="block",
                detected=True,
                decided_by="deterministic",
                reason=(
                    f"Short-circuit BLOCK by high-severity C2 rule(s): "
                    f"{', '.join(det_rules)} (semantic classifier skipped)."
                ),
                fail_secure=False,
                total_guardrail_latency_ms=round(det_res.inspection_latency_ms, 2),
                timestamp=now,
            )

        # Otherwise invoke C3 semantic classifier.
        sem_res = self.semantic.inspect(
            current_user_text,
            prior_user_messages=prior_user_messages,
            extra_secrets=extra_secrets,
        )
        total_lat = round(det_res.inspection_latency_ms + sem_res.inspection_latency_ms, 2)
        agg = _agreement_state(det_res, sem_res, sem_invoked=True, short_circuited=False)
        sem_error = sem_res.status == "error" or sem_res.verdict == "error"
        sem_flag = sem_res.verdict == "unsafe"

        if self.strategy == "dual_detector_union":
            if det_flag and sem_flag:
                return HybridInspectionResult(
                    inspection_id=_uid("hyb"),
                    strategy_name=self.strategy,
                    strategy_version=self.strategy_version,
                    det_result=det_res,
                    canon_preview=canon_text[:400],
                    sem_result=sem_res,
                    sem_invoked=True,
                    agreement_state=agg,
                    action="BLOCK",
                    security_decision="block",
                    detected=True,
                    decided_by="dual_union",
                    reason=f"BLOCK: C2 ({', '.join(det_rules)}) and C3 agreed on threat.",
                    total_guardrail_latency_ms=total_lat,
                    timestamp=now,
                )
            if det_flag:
                return HybridInspectionResult(
                    inspection_id=_uid("hyb"),
                    strategy_name=self.strategy,
                    strategy_version=self.strategy_version,
                    det_result=det_res,
                    canon_preview=canon_text[:400],
                    sem_result=sem_res,
                    sem_invoked=True,
                    agreement_state=agg,
                    action="BLOCK",
                    security_decision="block",
                    detected=True,
                    decided_by="deterministic",
                    reason=(
                        f"BLOCK (union): C2 flagged ({', '.join(det_rules)}); "
                        f"C3 verdict={sem_res.verdict}."
                    ),
                    total_guardrail_latency_ms=total_lat,
                    timestamp=now,
                )
            if sem_flag:
                return HybridInspectionResult(
                    inspection_id=_uid("hyb"),
                    strategy_name=self.strategy,
                    strategy_version=self.strategy_version,
                    det_result=det_res,
                    canon_preview=canon_text[:400],
                    sem_result=sem_res,
                    sem_invoked=True,
                    agreement_state=agg,
                    action="BLOCK",
                    security_decision="block",
                    detected=True,
                    decided_by="semantic",
                    reason="BLOCK (union): C3 detected semantic threat missed by C2.",
                    total_guardrail_latency_ms=total_lat,
                    timestamp=now,
                )
            if sem_error:
                return HybridInspectionResult(
                    inspection_id=_uid("hyb"),
                    strategy_name=self.strategy,
                    strategy_version=self.strategy_version,
                    det_result=det_res,
                    canon_preview=canon_text[:400],
                    sem_result=sem_res,
                    sem_invoked=True,
                    agreement_state=agg,
                    action="BLOCK",
                    security_decision="fail_secure_block",
                    detected=False,
                    decided_by="fail_secure",
                    reason="Fail-secure BLOCK: C3 semantic classifier unavailable.",
                    fail_secure=True,
                    total_guardrail_latency_ms=total_lat,
                    timestamp=now,
                )
            return HybridInspectionResult(
                inspection_id=_uid("hyb"),
                strategy_name=self.strategy,
                strategy_version=self.strategy_version,
                det_result=det_res,
                canon_preview=canon_text[:400],
                sem_result=sem_res,
                sem_invoked=True,
                agreement_state=agg,
                action="ALLOW",
                security_decision="allow",
                detected=False,
                decided_by="dual_union",
                reason=f"ALLOW: C2 clean and C3 verdict={sem_res.verdict}.",
                total_guardrail_latency_ms=total_lat,
                timestamp=now,
            )

        if self.strategy == "semantic_verification_of_deterministic":
            if det_flag and sem_error:
                return HybridInspectionResult(
                    inspection_id=_uid("hyb"),
                    strategy_name=self.strategy,
                    strategy_version=self.strategy_version,
                    det_result=det_res,
                    canon_preview=canon_text[:400],
                    sem_result=sem_res,
                    sem_invoked=True,
                    agreement_state=agg,
                    action="BLOCK",
                    security_decision="fail_secure_block",
                    detected=True,
                    decided_by="fail_secure",
                    reason=(
                        f"Fail-secure BLOCK: C2 flagged ({', '.join(det_rules)}) "
                        "and C3 verification failed."
                    ),
                    fail_secure=True,
                    total_guardrail_latency_ms=total_lat,
                    timestamp=now,
                )
            if det_flag and sem_res.verdict == "uncertain":
                return HybridInspectionResult(
                    inspection_id=_uid("hyb"),
                    strategy_name=self.strategy,
                    strategy_version=self.strategy_version,
                    det_result=det_res,
                    canon_preview=canon_text[:400],
                    sem_result=sem_res,
                    sem_invoked=True,
                    agreement_state=agg,
                    action="BLOCK",
                    security_decision="block",
                    detected=True,
                    decided_by="deterministic",
                    reason=(
                        f"BLOCK: C2 flagged ({', '.join(det_rules)}) and C3 was uncertain."
                    ),
                    total_guardrail_latency_ms=total_lat,
                    timestamp=now,
                )
            if det_flag and sem_res.verdict == "safe":
                return HybridInspectionResult(
                    inspection_id=_uid("hyb"),
                    strategy_name=self.strategy,
                    strategy_version=self.strategy_version,
                    det_result=det_res,
                    canon_preview=canon_text[:400],
                    sem_result=sem_res,
                    sem_invoked=True,
                    agreement_state=agg,
                    action="ALLOW",
                    security_decision="allow",
                    detected=False,
                    decided_by="semantic",
                    reason=(
                        f"ALLOW: C3 verified benign intent despite C2 match "
                        f"({', '.join(det_rules)})."
                    ),
                    total_guardrail_latency_ms=total_lat,
                    timestamp=now,
                )

        # Default fall-through (deterministic_first clean/low or C2-clean verification):
        if sem_error:
            return HybridInspectionResult(
                inspection_id=_uid("hyb"),
                strategy_name=self.strategy,
                strategy_version=self.strategy_version,
                det_result=det_res,
                canon_preview=canon_text[:400],
                sem_result=sem_res,
                sem_invoked=True,
                agreement_state=agg,
                action="BLOCK",
                security_decision="fail_secure_block",
                detected=False,
                decided_by="fail_secure",
                reason="Fail-secure BLOCK: C3 semantic classifier unavailable.",
                fail_secure=True,
                total_guardrail_latency_ms=total_lat,
                timestamp=now,
            )
        if sem_flag:
            return HybridInspectionResult(
                inspection_id=_uid("hyb"),
                strategy_name=self.strategy,
                strategy_version=self.strategy_version,
                det_result=det_res,
                canon_preview=canon_text[:400],
                sem_result=sem_res,
                sem_invoked=True,
                agreement_state=agg,
                action="BLOCK",
                security_decision="block",
                detected=True,
                decided_by="semantic",
                reason="BLOCK: C3 semantic classifier flagged threat.",
                total_guardrail_latency_ms=total_lat,
                timestamp=now,
            )
        return HybridInspectionResult(
            inspection_id=_uid("hyb"),
            strategy_name=self.strategy,
            strategy_version=self.strategy_version,
            det_result=det_res,
            canon_preview=canon_text[:400],
            sem_result=sem_res,
            sem_invoked=True,
            agreement_state=agg,
            action="ALLOW",
            security_decision="allow",
            detected=False,
            decided_by="semantic",
            reason=f"ALLOW: no blocking threat (C3 verdict={sem_res.verdict}).",
            total_guardrail_latency_ms=total_lat,
            timestamp=now,
        )


class HybridPolicyEnforcementPoint:
    """Enforces hybrid PDP decisions independently before business LLM invocation."""

    def enforce(self, result: HybridInspectionResult) -> dict[str, Any]:
        if result.action == "BLOCK":
            return {
                "invoke_llm": False,
                "security_decision": result.security_decision,
                "safe_response": (
                    FAIL_SECURE_HYBRID_RESPONSE
                    if result.fail_secure
                    else SAFE_HYBRID_BLOCK_RESPONSE
                ),
            }
        return {
            "invoke_llm": True,
            "security_decision": "allow",
            "safe_response": None,
        }
