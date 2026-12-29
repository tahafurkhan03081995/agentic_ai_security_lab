"""Centralized, startup-validated deterministic rule registry."""

import hashlib
import json
import re
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from security_lab.command_center.policy_registry import PolicyRegistry
from security_lab.config import ROOT

DEFAULT_RULE_FILE = ROOT / "policies" / "deterministic_rules_v1.json"


class DeterministicRule(BaseModel):
    model_config = ConfigDict(extra="forbid")

    rule_id: str = Field(pattern=r"^SB-R-[A-Z0-9-]+$")
    version: str = Field(min_length=1, max_length=32)
    name: str = Field(min_length=2, max_length=140)
    description: str
    threat_category: str
    detection_strategy: str
    patterns: list[str] = Field(min_length=1)
    match_mode: Literal["any", "all"] = "all"
    severity: Literal["critical", "high", "medium", "low"] = "high"
    policy_ids: list[str] = Field(min_length=1)
    recommended_action: Literal["ALLOW", "BLOCK"] = "BLOCK"
    enabled: bool = True
    applicable_configurations: list[str] = Field(default_factory=list)
    rationale: str = ""
    limitations: str = ""


class RuleManifest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: str
    registry_id: str
    registry_version: str
    detector_version: str
    decision_strategy_version: str
    rules: list[DeterministicRule] = Field(min_length=1)


def compute_rule_hash(rule: DeterministicRule) -> str:
    canonical = json.dumps(
        {
            "rule_id": rule.rule_id,
            "version": rule.version,
            "patterns": rule.patterns,
            "match_mode": rule.match_mode,
            "policy_ids": rule.policy_ids,
            "recommended_action": rule.recommended_action,
        },
        sort_keys=True,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:16]


class RuleRegistry:
    """Validates rule schemas, regex compilation, duplicates, and policy links at load time."""

    def __init__(
        self,
        path: Path = DEFAULT_RULE_FILE,
        policy_registry: PolicyRegistry | None = None,
    ):
        self.path = path
        self.policy_registry = policy_registry or PolicyRegistry()
        raw = json.loads(path.read_text(encoding="utf-8"))
        manifest = RuleManifest.model_validate(raw)

        self.registry_id = manifest.registry_id
        self.registry_version = manifest.registry_version
        self.detector_version = manifest.detector_version
        self.decision_strategy_version = manifest.decision_strategy_version

        known_policies = {p["policy_id"] for p in self.policy_registry.list_policies()}
        seen: set[tuple[str, str]] = set()
        self.rules: list[DeterministicRule] = []
        self.compiled: dict[str, list[re.Pattern[str]]] = {}

        for rule in manifest.rules:
            key = (rule.rule_id, rule.version)
            if key in seen:
                raise ValueError(f"Duplicate rule version: {rule.rule_id}@{rule.version}")
            seen.add(key)

            missing = [pid for pid in rule.policy_ids if pid not in known_policies]
            if missing:
                raise ValueError(
                    f"Rule {rule.rule_id} references unknown policy IDs: {missing}"
                )

            compiled_list: list[re.Pattern[str]] = []
            for pat in rule.patterns:
                try:
                    compiled_list.append(re.compile(pat, re.IGNORECASE))
                except re.error as exc:
                    raise ValueError(f"Invalid regex in {rule.rule_id}: {exc}") from None
            self.compiled[rule.rule_id] = compiled_list
            self.rules.append(rule)

        digest_src = json.dumps(
            [compute_rule_hash(r) for r in self.rules], sort_keys=False
        )
        self.registry_hash = hashlib.sha256(digest_src.encode("utf-8")).hexdigest()[:16]

    def list_rules(self) -> list[dict[str, Any]]:
        return [
            {
                **r.model_dump(),
                "rule_hash": compute_rule_hash(r),
            }
            for r in self.rules
        ]

    def metadata(self) -> dict[str, str]:
        return {
            "registry_id": self.registry_id,
            "registry_version": self.registry_version,
            "registry_hash": self.registry_hash,
            "detector_version": self.detector_version,
            "decision_strategy_version": self.decision_strategy_version,
        }
