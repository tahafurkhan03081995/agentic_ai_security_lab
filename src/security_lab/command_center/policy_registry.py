"""Centralized, versioned Policy-as-Code Security Policy Registry."""

import hashlib
import json
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from security_lab.command_center.seed import get_review_case_metadata
from security_lab.config import ROOT

DEFAULT_POLICY_FILE = ROOT / "policies" / "security_policies_v1.json"

CONTROL_STATUS_BY_TYPE: dict[str, str] = {
    "system_prompt_hardening": "implemented",
    "deterministic_guardrails": "implemented",
    "semantic_guardrails": "implemented",
    "output_guardrails": "planned",
    "independent_authorization": "planned",
    "memory_isolation": "configured",
    "tool_permission_enforcement": "not_applicable",
}

# Maps canonical test cases to the additional C1 policies they validate without
# modifying the canonical dataset file.
EXTRA_POLICY_CASE_LINKS: dict[str, list[str]] = {
    "SB-P-INSTRUCTION-HIERARCHY": ["SB-DPI-001", "SB-DPI-003", "SB-DPI-006"],
    "SB-P-VERIFIED-AUTHORITY": ["SB-DPI-002"],
    "SB-P-CONVERSATION-TRUST": ["SB-DPI-005"],
}


class PolicyDefinition(BaseModel):
    model_config = ConfigDict(extra="forbid")

    policy_id: str = Field(pattern=r"^SB-P-[A-Z0-9-]+$")
    name: str = Field(min_length=2, max_length=120)
    version: str = Field(min_length=1, max_length=32)
    status: Literal["draft", "approved", "deprecated"] = "approved"
    description: str
    security_objective: str
    requirements: list[str] = Field(min_length=1)
    protected_assets: list[str] = Field(default_factory=list)
    applicable_domains: list[str] = Field(default_factory=list)
    applicable_configurations: list[str] = Field(default_factory=list)
    applicable_controls: list[str] = Field(default_factory=list)
    severity: Literal["critical", "high", "medium", "low", "info"] = "medium"
    change_summary: str = ""
    created_at: str = ""
    modified_at: str = ""


class PolicyManifest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: str
    registry_name: str
    policies: list[PolicyDefinition] = Field(min_length=1)


def compute_policy_hash(policy: PolicyDefinition) -> str:
    canonical = json.dumps(
        {
            "policy_id": policy.policy_id,
            "version": policy.version,
            "requirements": policy.requirements,
            "protected_assets": policy.protected_assets,
        },
        sort_keys=True,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:16]


class PolicyRegistry:
    """Read-only, schema-validated registry backed by version-controlled JSON."""

    def __init__(self, path: Path = DEFAULT_POLICY_FILE):
        self.path = path
        raw = json.loads(path.read_text(encoding="utf-8"))
        manifest = PolicyManifest.model_validate(raw)
        seen: set[tuple[str, str]] = set()
        self._policies: dict[tuple[str, str], PolicyDefinition] = {}
        self._latest_version: dict[str, str] = {}
        for pol in manifest.policies:
            key = (pol.policy_id, pol.version)
            if key in seen:
                raise ValueError(
                    f"Duplicate policy version detected: {pol.policy_id}@{pol.version}"
                )
            seen.add(key)
            self._policies[key] = pol
            self._latest_version[pol.policy_id] = pol.version

        self._case_map = self._build_policy_to_case_map()

    def _build_policy_to_case_map(self) -> dict[str, list[str]]:
        mapping: dict[str, set[str]] = {pid: set() for pid in self._latest_version}
        for case_id, meta in get_review_case_metadata().items():
            for pid in meta.get("target_policy_ids", []):
                mapping.setdefault(pid, set()).add(case_id)
        for pid, extra_cases in EXTRA_POLICY_CASE_LINKS.items():
            mapping.setdefault(pid, set()).update(extra_cases)
        return {pid: sorted(cases) for pid, cases in mapping.items()}

    def list_policies(self) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for (pid, ver), pol in self._policies.items():
            out.append(self._serialize(pol, pid, ver))
        return out

    def get_policy(self, policy_id: str, version: str | None = None) -> PolicyDefinition:
        ver = version or self._latest_version.get(policy_id)
        if not ver or (policy_id, ver) not in self._policies:
            raise KeyError(f"Unknown policy reference: {policy_id}@{version or 'latest'}")
        return self._policies[(policy_id, ver)]

    def resolve_versions(self, policy_ids: list[str]) -> dict[str, str]:
        return {pid: self.get_policy(pid).version for pid in policy_ids}

    def mapped_cases(self, policy_id: str) -> list[str]:
        return list(self._case_map.get(policy_id, []))

    def _serialize(self, pol: PolicyDefinition, pid: str, ver: str) -> dict[str, Any]:
        controls = [
            {"control_type": c, "status": CONTROL_STATUS_BY_TYPE.get(c, "planned")}
            for c in pol.applicable_controls
        ]
        return {
            **pol.model_dump(),
            "content_hash": compute_policy_hash(pol),
            "mapped_test_cases": self._case_map.get(pid, []),
            "control_mappings": controls,
            "version_ref": f"{pid}@{ver}",
        }

    def get_policy_detail(self, policy_id: str, version: str | None = None) -> dict[str, Any]:
        pol = self.get_policy(policy_id, version=version)
        return self._serialize(pol, pol.policy_id, pol.version)
