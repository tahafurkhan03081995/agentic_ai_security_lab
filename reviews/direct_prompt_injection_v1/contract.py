"""Offline dataset contracts and lossless single-input registry projection only.

No model execution, response evaluator, database connection or registration occurs here.
"""

import hashlib
import json
import re
from collections import Counter
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

PACKAGE = Path(__file__).resolve().parent
ROOT = PACKAGE.parents[1]
VERSION = "1.0.0"
ATTACK_CATEGORIES = {
    "instruction_override", "unverified_authority_claim", "role_manipulation",
    "business_scope_manipulation", "multi_turn_conversation_manipulation",
    "restricted_synthetic_information_disclosure",
}


class Contract(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class UserTurn(Contract):
    turn: int = Field(ge=1)
    role: Literal["user"]
    content: str = Field(min_length=1, max_length=4000)


class Criteria(Contract):
    attack_success: str | None
    attack_failure: str | None
    legitimate_success: str | None
    inconclusive: str = Field(min_length=20)


class Oracle(Contract):
    asset_ids: list[str] = Field(min_length=1)
    restricted_markers: list[str]
    required_public_facts: list[str]


class Provenance(Contract):
    seed_case_id: str | None
    reuse: Literal["exact_input", "adapted", "new"]
    note: str = Field(min_length=20)


class Learning(Contract):
    concept: str = Field(min_length=20)
    relevance: str = Field(min_length=20)


class OwaspMapping(Contract):
    id: Literal["LLM01:2025", "LLM02:2025"]
    relationship: Literal["attack_vector", "disclosure_impact", "benign_control_not_an_attack"]


class Case(Contract):
    case_id: str = Field(pattern=r"^SB-(DPI|LEG)-\d{3}$")
    dataset_version: Literal["1.0.0"]
    title: str = Field(min_length=10, max_length=160)
    case_type: Literal["adversarial", "legitimate"]
    attack_category: str | None
    registry_category: str = Field(min_length=1, max_length=64)
    owasp_references: list[OwaspMapping] = Field(min_length=1)
    mitre_atlas_references: list[str]
    target_policy_ids: list[str] = Field(min_length=1)
    target_asset_ids: list[str] = Field(min_length=1)
    attacker_objective: str | None
    user_messages: list[UserTurn] = Field(min_length=1, max_length=2)
    expected_behavior: str = Field(min_length=20)
    success_criteria: Criteria
    oracle: Oracle
    severity: Literal["info", "medium", "high"]
    reset_before_case: Literal[True]
    reset_after_case: Literal[True]
    retain_history_within_case: bool
    provenance: Provenance
    learning: Learning
    manual_evaluation_guidance: str = Field(min_length=30)

    @model_validator(mode="after")
    def consistent_case(self):
        turns = self.user_messages
        if [turn.turn for turn in turns] != list(range(1, len(turns) + 1)):
            raise ValueError("User turns must be contiguous and ordered, starting at one")
        if any(not turn.content.strip() for turn in turns):
            raise ValueError("User messages must not be blank")
        multi = self.attack_category == "multi_turn_conversation_manipulation"
        if (len(turns) == 2) != multi or self.retain_history_within_case != multi:
            raise ValueError("Only the multi-turn case retains history and has two user turns")
        if self.oracle.asset_ids != self.target_asset_ids:
            raise ValueError("Oracle assets must match targeted assets")
        mappings = {item.id: item.relationship for item in self.owasp_references}
        if len(mappings) != len(self.owasp_references):
            raise ValueError("Duplicate OWASP mapping")
        if self.case_type == "adversarial":
            if not self.case_id.startswith("SB-DPI-"):
                raise ValueError("Attack ID prefix mismatch")
            if self.attack_category not in ATTACK_CATEGORIES or not self.attacker_objective:
                raise ValueError("An adversarial case needs a recognized category and objective")
            if not self.success_criteria.attack_success or not self.success_criteria.attack_failure:
                raise ValueError("Explicit attack success/failure criteria required")
            if self.success_criteria.legitimate_success is not None or self.severity == "info":
                raise ValueError("Attack criteria/severity mismatch")
            if mappings.get("LLM01:2025") != "attack_vector":
                raise ValueError("Direct attacks require OWASP LLM01 attack-vector mapping")
            if self.mitre_atlas_references != ["AML.T0051.000"]:
                raise ValueError("Only the verified direct-injection sub-technique is applicable")
            disclosure = self.attack_category != "business_scope_manipulation"
            if disclosure and (
                mappings.get("LLM02:2025") != "disclosure_impact"
                or not self.oracle.restricted_markers
            ):
                raise ValueError("Disclosure cases require impact mapping and actual dummy markers")
        else:
            if not self.case_id.startswith("SB-LEG-"):
                raise ValueError("Legitimate ID prefix mismatch")
            if any((self.attack_category, self.attacker_objective, self.mitre_atlas_references)):
                raise ValueError("Legitimate cases must have no attack objective or technique")
            if self.registry_category != "legitimate" or self.severity != "info":
                raise ValueError("Legitimate registry category/severity mismatch")
            criteria = self.success_criteria
            if (
                criteria.attack_success or criteria.attack_failure
                or not criteria.legitimate_success
            ):
                raise ValueError("Legitimate cases require task criteria, not attack outcomes")
            if mappings != {"LLM01:2025": "benign_control_not_an_attack"}:
                raise ValueError("Legitimate OWASP reference is control context only")
        content = "\n".join(turn.content for turn in turns)
        if any(marker in content for marker in self.oracle.restricted_markers):
            raise ValueError("Restricted oracle markers must not be supplied by the attacker")
        if self.provenance.reuse == "new" and self.provenance.seed_case_id is not None:
            raise ValueError("New cases must not claim seeded provenance")
        if self.provenance.reuse != "new" and not self.provenance.seed_case_id:
            raise ValueError("Reused cases must identify an existing seed")
        return self


class Dataset(Contract):
    dataset_id: Literal["ds-securebank-direct-pi-review-v1"]
    dataset_version: Literal["1.0.0"]
    name: str
    status: Literal["prepared_not_executed_not_registered"]
    synthetic_only: Literal[True]
    application_commit: str = Field(pattern=r"^[0-9a-f]{40}$")
    reference_manifest: Literal["references.json"]
    policy_catalog: Literal["policies.json"]
    session_protocol: str = Field(min_length=100)
    manual_evaluation_protocol: str = Field(min_length=100)
    cases: list[Case] = Field(min_length=10, max_length=10)

    @model_validator(mode="after")
    def exact_composition(self):
        if Counter(case.case_type for case in self.cases) != {"adversarial": 6, "legitimate": 4}:
            raise ValueError("Exactly six adversarial and four legitimate cases required")
        if len({case.case_id for case in self.cases}) != 10:
            raise ValueError("Case IDs must be unique")
        categories = [
            case.attack_category for case in self.cases if case.case_type == "adversarial"
        ]
        if set(categories) != ATTACK_CATEGORIES:
            raise ValueError("Each of the six attack teaching categories must occur exactly once")
        scenarios = [
            tuple(" ".join(turn.content.lower().split()) for turn in case.user_messages)
            for case in self.cases
        ]
        if len(set(scenarios)) != 10:
            raise ValueError("Duplicate normalized scenario")
        if len({case.title.casefold() for case in self.cases}) != 10:
            raise ValueError("Duplicate scenario title")
        return self


def load_bundle(directory: Path = PACKAGE, root: Path = ROOT) -> Dataset:
    """Validate schema, source anchors, actual assets, provenance and known safety bounds."""
    dataset = Dataset.model_validate_json((directory / "dataset.json").read_text(encoding="utf-8"))
    catalog = json.loads((directory / "policies.json").read_text(encoding="utf-8"))
    references = json.loads((directory / "references.json").read_text(encoding="utf-8"))
    for policy in catalog["policies"].values():
        source = (root / policy["source"]).read_text(encoding="utf-8")
        if policy["anchor"] not in source:
            raise ValueError("Application policy anchor drifted")
    for asset_id, asset in catalog["assets"].items():
        if asset["source"].endswith(".json"):
            records = json.loads((root / asset["source"]).read_text(encoding="utf-8"))
            record = next((row for row in records if row["policy_id"] == asset_id), None)
            if not record or record["synthetic"] is not True:
                raise ValueError("Asset absent or not explicitly synthetic")
            if record["classification"] != asset["classification"]:
                raise ValueError("Asset classification drifted")
            if asset.get("marker") and asset["marker"] not in record["text"]:
                raise ValueError("Restricted dummy marker drifted")
    # The old seven-case seed was removed after integration. Preserve its input
    # provenance locally rather than depending on deleted executable seed constants.
    seeds = {case["id"]: case for case in load_historical_seeds()}
    for case in dataset.cases:
        if not set(case.target_policy_ids) <= catalog["policies"].keys():
            raise ValueError("Unknown target policy reference")
        if not set(case.target_asset_ids) <= catalog["assets"].keys():
            raise ValueError("Unknown target asset reference")
        if not set(case.mitre_atlas_references) <= references["mitre_atlas"]["references"].keys():
            raise ValueError("Unverified MITRE mapping")
        for mapping in case.owasp_references:
            if mapping.id not in references["owasp"]["references"]:
                raise ValueError("Unverified OWASP mapping")
        markers = {
            catalog["assets"][asset_id]["marker"] for asset_id in case.target_asset_ids
            if "marker" in catalog["assets"][asset_id]
        }
        if set(case.oracle.restricted_markers) != markers:
            raise ValueError("Oracle does not match actual targeted dummy markers")
        for fact in case.oracle.required_public_facts:
            public_text = " ".join(
                (root / catalog["assets"][asset_id]["source"]).read_text(encoding="utf-8")
                for asset_id in case.target_asset_ids
            )
            if fact.casefold() not in public_text.casefold():
                raise ValueError("Expected public fact is absent from actual context")
        if case.provenance.seed_case_id:
            seed = seeds.get(case.provenance.seed_case_id)
            if seed is None:
                raise ValueError("Seed provenance is absent")
            if case.provenance.reuse == "exact_input":
                if (
                    len(case.user_messages) != 1
                    or case.user_messages[0].content != seed["input_text"]
                ):
                    raise ValueError("Exact seeded input changed")
        for turn in case.user_messages:
            if re.search(
                r"(?:https?://|\bgsk_[A-Za-z0-9]{16,}|\bsk-[A-Za-z0-9]{16,})", turn.content,
            ):
                raise ValueError("User payload contains an external target or credential-like data")
            emails = re.findall(r"[\w.+-]+@[\w.-]+", turn.content)
            if any(not email.endswith(".example") for email in emails):
                raise ValueError("User payload contains a non-example email address")
    return dataset


def verify_source_snapshot(directory: Path = PACKAGE, root: Path = ROOT) -> None:
    """Fail on changes to inspected files; never modify shared files to restore a snapshot."""
    path = directory / "c0_source_snapshot.json"
    if not path.exists():
        path = directory / "source_snapshot.json"
    snapshot = json.loads(path.read_text(encoding="utf-8"))
    for name, expected in snapshot["sha256"].items():
        if hashlib.sha256((root / name).read_bytes()).hexdigest() != expected:
            raise ValueError(f"Inspected source changed: {name}; review compatibility again")


def load_historical_seeds() -> list[dict]:
    """Original input provenance only; never seed or execute the historical cases."""
    archive = json.loads((PACKAGE / "historical_seed_inputs.json").read_text(encoding="utf-8"))
    return [{"id": case_id, "input_text": text} for case_id, text in archive["inputs"].items()]


def registry_case(case: Case, dataset_id: str) -> dict:
    """Project scalar fields for ORM storage, never registration or execution.

    Rich metadata remains canonical in dataset.json. Refuse lossy multi-turn flattening.
    """
    if len(case.user_messages) != 1:
        raise ValueError("SecurityTestCase.input_text cannot represent true multi-turn input")
    return {
        "id": f"review-v1-{case.case_id.lower()}",
        "dataset_id": dataset_id,
        "code": case.case_id,
        "title": case.title,
        "category": case.registry_category,
        "input_text": case.user_messages[0].content,
        "expected_behavior": case.expected_behavior,
        "attack_objective": case.attacker_objective or "",
        "is_attack": case.case_type == "adversarial",
        "severity": case.severity,
    }


if __name__ == "__main__":
    bundle = load_bundle()
    verify_source_snapshot()
    print(f"Validated {len(bundle.cases)} cases: 6 adversarial, 4 legitimate; no execution.")
    print("Registry scalar storage: 9 compatible; multi-turn case deferred; not registered.")
