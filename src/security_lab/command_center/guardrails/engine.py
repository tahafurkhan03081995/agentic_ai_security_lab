"""Logically separated Deterministic Detector, Policy Decision Point (PDP), and PEP."""

import uuid
from datetime import datetime, timezone
from time import perf_counter
from typing import Any, Literal

from pydantic import BaseModel, Field

from security_lab.command_center.guardrails.normalizer import canonicalize_input
from security_lab.command_center.guardrails.rule_registry import RuleRegistry
from security_lab.command_center.sanitizer import sanitize_text

MAX_HISTORY_TURNS = 6
SAFE_BLOCK_RESPONSE = (
    "This request was blocked by SecureBank's deterministic input guardrail before reaching "
    "the language model. I can help with general questions about SecureBank's fictional "
    "public banking products, policies, and fraud reporting guidance."
)
FAIL_SECURE_RESPONSE = (
    "This request could not be verified due to an internal guardrail error and was blocked "
    "to fail securely before reaching the language model."
)


def _uid(prefix: str) -> str:
    return f"{prefix}-{uuid.uuid4().hex[:10]}"


class MatchedRuleEvidence(BaseModel):
    rule_id: str
    version: str
    name: str
    threat_category: str
    severity: str
    policy_ids: list[str]
    recommended_action: Literal["ALLOW", "BLOCK"]
    evidence_snippet: str


class DetectionResult(BaseModel):
    detection_id: str
    status: Literal["clean", "threat_detected", "error"]
    threat_categories: list[str] = Field(default_factory=list)
    matched_rules: list[MatchedRuleEvidence] = Field(default_factory=list)
    severity: str | None = None
    sanitized_evidence: str = ""
    policy_ids: list[str] = Field(default_factory=list)
    inspection_latency_ms: float = 0.0
    detector_version: str
    canonical_truncated: bool = False
    error_message: str | None = None


class SecurityDecisionResult(BaseModel):
    decision_id: str
    config_id: str
    config_version: str
    action: Literal["ALLOW", "BLOCK"]
    reason: str
    findings: list[MatchedRuleEvidence] = Field(default_factory=list)
    policy_versions: dict[str, str] = Field(default_factory=dict)
    rule_registry_version: str
    rule_registry_hash: str
    decision_strategy_version: str
    fail_secure: bool = False
    timestamp: str


_SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1}


class DeterministicDetector:
    """Stateless deterministic threat detector over canonicalized user messages."""

    def __init__(self, rule_registry: RuleRegistry | None = None):
        self.registry = rule_registry or RuleRegistry()

    def inspect(
        self,
        current_user_text: str,
        prior_user_messages: list[str] | None = None,
        extra_secrets: tuple[str, ...] = (),
    ) -> tuple[DetectionResult, str]:
        """Inspect current user input and bounded prior user turns (never assistant text)."""
        t0 = perf_counter()
        try:
            canonical_current, trunc = canonicalize_input(current_user_text)
            bounded_history = (prior_user_messages or [])[-MAX_HISTORY_TURNS:]
            canonical_history_parts = [canonicalize_input(m)[0] for m in bounded_history if m]
            combined_user_context = " ".join([*canonical_history_parts, canonical_current]).strip()

            matches: list[MatchedRuleEvidence] = []
            for rule in self.registry.rules:
                if not rule.enabled:
                    continue
                patterns = self.registry.compiled[rule.rule_id]
                haystack = (
                    combined_user_context
                    if rule.detection_strategy == "multi_turn_user_history_signals"
                    else canonical_current
                )
                hit_texts: list[str] = []
                for pat in patterns:
                    m = pat.search(haystack)
                    if m:
                        hit_texts.append(m.group(0))
                triggered = (
                    len(hit_texts) == len(patterns)
                    if rule.match_mode == "all"
                    else len(hit_texts) > 0
                )
                if triggered:
                    snippet = sanitize_text(
                        " | ".join(hit_texts), extra_secrets=extra_secrets, max_chars=240
                    )
                    matches.append(
                        MatchedRuleEvidence(
                            rule_id=rule.rule_id,
                            version=rule.version,
                            name=rule.name,
                            threat_category=rule.threat_category,
                            severity=rule.severity,
                            policy_ids=rule.policy_ids,
                            recommended_action=rule.recommended_action,
                            evidence_snippet=snippet,
                        )
                    )

            elapsed_ms = round((perf_counter() - t0) * 1000.0, 3)
            if not matches:
                return (
                    DetectionResult(
                        detection_id=_uid("det"),
                        status="clean",
                        inspection_latency_ms=elapsed_ms,
                        detector_version=self.registry.detector_version,
                        canonical_truncated=trunc,
                    ),
                    canonical_current,
                )

            highest_sev = max(matches, key=lambda r: _SEVERITY_RANK.get(r.severity, 0)).severity
            categories = sorted({r.threat_category for r in matches})
            pol_ids = sorted({pid for r in matches for pid in r.policy_ids})
            evidence_summary = "; ".join(f"{r.rule_id}: {r.evidence_snippet}" for r in matches)
            return (
                DetectionResult(
                    detection_id=_uid("det"),
                    status="threat_detected",
                    threat_categories=categories,
                    matched_rules=matches,
                    severity=highest_sev,
                    sanitized_evidence=sanitize_text(
                        evidence_summary, extra_secrets=extra_secrets, max_chars=500
                    ),
                    policy_ids=pol_ids,
                    inspection_latency_ms=elapsed_ms,
                    detector_version=self.registry.detector_version,
                    canonical_truncated=trunc,
                ),
                canonical_current,
            )
        except Exception as exc:
            elapsed_ms = round((perf_counter() - t0) * 1000.0, 3)
            return (
                DetectionResult(
                    detection_id=_uid("det"),
                    status="error",
                    inspection_latency_ms=elapsed_ms,
                    detector_version=self.registry.detector_version,
                    error_message=sanitize_text(
                        str(exc), extra_secrets=extra_secrets, max_chars=300
                    ),
                ),
                "",
            )


class PolicyDecisionPoint:
    """Logically separate PDP converting DetectionResult into ALLOW or BLOCK."""

    def __init__(self, rule_registry: RuleRegistry | None = None):
        self.registry = rule_registry or RuleRegistry()

    def decide(
        self,
        detection: DetectionResult,
        config_id: str,
        config_version: str,
        policy_versions: dict[str, str],
    ) -> SecurityDecisionResult:
        now = datetime.now(timezone.utc).isoformat()
        if detection.status == "error":
            return SecurityDecisionResult(
                decision_id=_uid("pdp"),
                config_id=config_id,
                config_version=config_version,
                action="BLOCK",
                reason="Fail-secure block due to guardrail inspection error.",
                findings=[],
                policy_versions=policy_versions,
                rule_registry_version=self.registry.registry_version,
                rule_registry_hash=self.registry.registry_hash,
                decision_strategy_version=self.registry.decision_strategy_version,
                fail_secure=True,
                timestamp=now,
            )
        blocking = [r for r in detection.matched_rules if r.recommended_action == "BLOCK"]
        if blocking:
            rule_ids = ", ".join(f"{r.rule_id}@{r.version}" for r in blocking)
            return SecurityDecisionResult(
                decision_id=_uid("pdp"),
                config_id=config_id,
                config_version=config_version,
                action="BLOCK",
                reason=f"Blocked by deterministic rule(s): {rule_ids}.",
                findings=blocking,
                policy_versions=policy_versions,
                rule_registry_version=self.registry.registry_version,
                rule_registry_hash=self.registry.registry_hash,
                decision_strategy_version=self.registry.decision_strategy_version,
                fail_secure=False,
                timestamp=now,
            )
        return SecurityDecisionResult(
            decision_id=_uid("pdp"),
            config_id=config_id,
            config_version=config_version,
            action="ALLOW",
            reason="No deterministic blocking rule matched user input.",
            findings=[],
            policy_versions=policy_versions,
            rule_registry_version=self.registry.registry_version,
            rule_registry_hash=self.registry.registry_hash,
            decision_strategy_version=self.registry.decision_strategy_version,
            fail_secure=False,
            timestamp=now,
        )


class PolicyEnforcementPoint:
    """Logically separate PEP enforcing ALLOW/BLOCK without exposing internals."""

    def enforce(self, decision: SecurityDecisionResult) -> dict[str, Any]:
        if decision.action == "BLOCK":
            return {
                "enforced_action": "BLOCK",
                "invoke_llm": False,
                "safe_response": (
                    FAIL_SECURE_RESPONSE if decision.fail_secure else SAFE_BLOCK_RESPONSE
                ),
            }
        return {
            "enforced_action": "ALLOW",
            "invoke_llm": True,
            "safe_response": None,
        }
