"""Append-only framework alignment persistence; never used for runtime policy resolution."""

import hashlib
import json
from datetime import date
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, HttpUrl
from sqlalchemy import ForeignKeyConstraint, String, Text, UniqueConstraint, event, select
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column
from sqlalchemy.schema import CreateSchema

from security_lab.command_center.policy_registry import PolicyRegistry
from security_lab.config import ROOT

REGISTRY_PATH = ROOT / "policies" / "framework_alignments_v1.json"


class FrameworkMetadata(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    framework_id: str = Field(min_length=1, max_length=40)
    framework_name: str = Field(min_length=1)
    framework_version: str = Field(min_length=1, max_length=32)
    official_source_url: str
    framework_purpose: str = Field(min_length=1)
    reference_verification_status: Literal[
        "public_core_verified", "public_overview_verified_detailed_requirements_pending"
    ]
    reference_verification_date: str
    verified_references: dict[str, str]


class AlignmentMetadata(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    alignment_id: str = Field(min_length=1, max_length=120)
    policy_id: str = Field(pattern=r"^SB-P-[A-Z0-9-]+$", max_length=64)
    policy_version: str = Field(min_length=1, max_length=32)
    content_hash: str = Field(pattern=r"^[a-f0-9]{16}$")
    framework_id: str = Field(min_length=1, max_length=40)
    framework_version: str = Field(min_length=1, max_length=32)
    reference_key: str = Field(min_length=1, max_length=120)
    reference_identifier: str | None
    function_or_area: str = Field(min_length=1)
    rationale: str = Field(min_length=1)
    alignment_scope: str = Field(min_length=1)
    alignment_status: Literal["reference_verified", "conceptual_alignment"]
    reference_verification_status: Literal[
        "verified_public_core", "pending_detailed_reference_verification"
    ]
    supporting_control_ids: list[str]
    supporting_test_ids: list[str]
    supporting_evaluation_evidence: list[str]
    evidence_note: str = Field(min_length=1)
    risk_description: str = Field(min_length=1)
    risk_id: None
    risk_status: Literal["retrospective_description_not_approved_risk_register"]
    known_gaps: list[str] = Field(min_length=1)
    review_status: Literal["pending_review"]


class AlignmentRegistry(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    registry_version: str = Field(min_length=1, max_length=32)
    frameworks: list[FrameworkMetadata] = Field(min_length=1)
    alignments: list[AlignmentMetadata] = Field(min_length=1)


class GovernanceBase(DeclarativeBase):
    pass


class FrameworkRevision(GovernanceBase):
    __tablename__ = "framework_revisions"
    __table_args__ = {"schema": "governance"}
    framework_id: Mapped[str] = mapped_column(String(40), primary_key=True)
    framework_version: Mapped[str] = mapped_column(String(32), primary_key=True)
    registry_version: Mapped[str] = mapped_column(String(32), primary_key=True)
    payload: Mapped[str] = mapped_column(Text)


class PolicyIdentity(GovernanceBase):
    """Identity only: executable definitions remain authoritative in Git."""

    __tablename__ = "policy_identities"
    __table_args__ = {"schema": "governance"}
    policy_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    policy_version: Mapped[str] = mapped_column(String(32), primary_key=True)
    content_hash: Mapped[str] = mapped_column(String(64), primary_key=True)


class FrameworkAlignment(GovernanceBase):
    __tablename__ = "framework_alignments"
    __table_args__ = (
        ForeignKeyConstraint(
            ["framework_id", "framework_version", "registry_version"],
            [
                "governance.framework_revisions.framework_id",
                "governance.framework_revisions.framework_version",
                "governance.framework_revisions.registry_version",
            ],
        ),
        ForeignKeyConstraint(
            ["policy_id", "policy_version", "content_hash"],
            [
                "governance.policy_identities.policy_id",
                "governance.policy_identities.policy_version",
                "governance.policy_identities.content_hash",
            ],
        ),
        UniqueConstraint(
            "registry_version",
            "policy_id",
            "policy_version",
            "content_hash",
            "framework_id",
            "framework_version",
            "reference_key",
        ),
        {"schema": "governance"},
    )
    alignment_id: Mapped[str] = mapped_column(String(120), primary_key=True)
    registry_version: Mapped[str] = mapped_column(String(32), primary_key=True)
    policy_id: Mapped[str] = mapped_column(String(64))
    policy_version: Mapped[str] = mapped_column(String(32))
    content_hash: Mapped[str] = mapped_column(String(64))
    framework_id: Mapped[str] = mapped_column(String(40))
    framework_version: Mapped[str] = mapped_column(String(32))
    reference_key: Mapped[str] = mapped_column(String(120))
    payload: Mapped[str] = mapped_column(Text)


def migrate_governance(engine) -> None:
    """Add only these tables. Existing experiment tables and data are never altered."""
    with engine.begin() as connection:
        if engine.dialect.name == "postgresql":
            connection.execute(CreateSchema("governance", if_not_exists=True))
        GovernanceBase.metadata.create_all(connection)
        if engine.dialect.name == "sqlite":
            # Enforce only new foreign keys; preserve legacy SQLite experiment behavior.
            connection.exec_driver_sql("""
                CREATE TRIGGER IF NOT EXISTS governance_alignment_fk
                BEFORE INSERT ON framework_alignments
                BEGIN
                  SELECT RAISE(ABORT, 'Unknown governance framework') WHERE NOT EXISTS (
                    SELECT 1 FROM framework_revisions f WHERE
                      f.framework_id=NEW.framework_id AND
                      f.framework_version=NEW.framework_version AND
                      f.registry_version=NEW.registry_version);
                  SELECT RAISE(ABORT, 'Unknown governance policy identity') WHERE NOT EXISTS (
                    SELECT 1 FROM policy_identities p WHERE p.policy_id=NEW.policy_id AND
                      p.policy_version=NEW.policy_version AND p.content_hash=NEW.content_hash);
                END
            """)
            for table in GovernanceBase.metadata.sorted_tables:
                for operation in ("UPDATE", "DELETE"):
                    connection.exec_driver_sql(
                        f"CREATE TRIGGER IF NOT EXISTS immutable_{table.name}_{operation} "
                        f"BEFORE {operation} ON {table.name} BEGIN "
                        "SELECT RAISE(ABORT, 'Governance revisions are immutable'); END"
                    )


def canonical(value) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"))


def _immutable_insert(db, model, identity, values):
    existing = db.get(model, identity)
    if existing:
        if any(getattr(existing, key) != value for key, value in values.items()):
            raise ValueError("Published governance revision is immutable; use a new version")
        return 0
    db.add(model(**values))
    db.flush()
    return 1


def sync_alignments(db: Session, path: Path = REGISTRY_PATH) -> dict[str, int]:
    """Validate completely, then import atomically; caller owns commit/rollback.

    Same-version changes are rejected, not overwritten. New registry versions retain old rows.
    """
    document = AlignmentRegistry.model_validate_json(path.read_text(encoding="utf-8")).model_dump()
    version = document["registry_version"]
    if not isinstance(version, str) or not version or len(version) > 32:
        raise ValueError("Invalid registry version")
    frameworks = document["frameworks"]
    mappings = document["alignments"]
    framework_keys = {(f["framework_id"], f["framework_version"]) for f in frameworks}
    if len(framework_keys) != len(frameworks):
        raise ValueError("Duplicate framework")
    registry = PolicyRegistry()
    ids, refs = set(), set()
    for framework in frameworks:
        date.fromisoformat(framework["reference_verification_date"])
        if HttpUrl(framework["official_source_url"]).scheme != "https":
            raise ValueError("Framework sources must use HTTPS")
    for mapping in mappings:
        key = (
            mapping["policy_id"],
            mapping["policy_version"],
            mapping["framework_id"],
            mapping["framework_version"],
            mapping["reference_key"],
        )
        if mapping["alignment_id"] in ids or key in refs:
            raise ValueError("Duplicate alignment")
        ids.add(mapping["alignment_id"])
        refs.add(key)
        if (mapping["framework_id"], mapping["framework_version"]) not in framework_keys:
            raise ValueError("Unknown framework reference")
        policy = registry.get_policy_detail(mapping["policy_id"], mapping["policy_version"])
        if policy["content_hash"] != mapping["content_hash"]:
            raise ValueError("Policy hash mismatch")
        if not set(mapping["supporting_control_ids"]) <= set(policy["applicable_controls"]):
            raise ValueError("Unknown policy control")
        if not set(mapping["supporting_test_ids"]) <= set(policy["mapped_test_cases"]):
            raise ValueError("Unknown policy test")
        if mapping["review_status"] != "pending_review":
            raise ValueError("Human review has not been recorded for this import")
        if mapping["supporting_evaluation_evidence"]:
            raise ValueError("Evidence snapshots require a separately verified result import")
        framework = next(f for f in frameworks if (f["framework_id"], f["framework_version"])
            == (mapping["framework_id"], mapping["framework_version"]))
        expected = framework["verified_references"].get(mapping["reference_key"])
        if mapping["alignment_status"] == "reference_verified":
            if (
                not expected
                or mapping["reference_identifier"] != mapping["reference_key"]
                or mapping["reference_verification_status"] != "verified_public_core"
                or mapping["function_or_area"] != mapping["reference_key"].split()[0]
            ):
                raise ValueError("Unverified framework reference")
        elif mapping["alignment_status"] == "conceptual_alignment":
            if (
                mapping["reference_identifier"] is not None
                or mapping["reference_verification_status"]
                != "pending_detailed_reference_verification"
            ):
                raise ValueError("Conceptual mappings cannot claim verified identifiers")
        else:
            raise ValueError("Unsupported alignment status")
        for field in ("rationale", "alignment_scope", "known_gaps", "risk_description"):
            if not mapping.get(field):
                raise ValueError(f"Missing mapping field: {field}")
    counts = {"frameworks_added": 0, "identities_added": 0, "alignments_added": 0}
    # Savepoint protects the caller from partial imports even when a conflict occurs late.
    with db.begin_nested():
        old = list(
            db.scalars(
                select(FrameworkAlignment).where(FrameworkAlignment.registry_version == version)
            )
        )
        old_frameworks = list(
            db.scalars(
                select(FrameworkRevision).where(FrameworkRevision.registry_version == version)
            )
        )
        if old and {row.alignment_id for row in old} != ids:
            raise ValueError("Published revision membership is immutable")
        if (
            old_frameworks
            and {(r.framework_id, r.framework_version) for r in old_frameworks} != framework_keys
        ):
            raise ValueError("Published framework membership is immutable")
        for framework in frameworks:
            values = {k: framework[k] for k in ("framework_id", "framework_version")}
            values.update(registry_version=version, payload=canonical(framework))
            counts["frameworks_added"] += _immutable_insert(
                db,
                FrameworkRevision,
                (framework["framework_id"], framework["framework_version"], version),
                values,
            )
        for mapping in mappings:
            identity = {k: mapping[k] for k in ("policy_id", "policy_version", "content_hash")}
            counts["identities_added"] += _immutable_insert(
                db, PolicyIdentity, tuple(identity.values()), identity
            )
            values = {
                k: mapping[k]
                for k in (
                    "alignment_id",
                    "policy_id",
                    "policy_version",
                    "content_hash",
                    "framework_id",
                    "framework_version",
                    "reference_key",
                )
            }
            values.update(registry_version=version, payload=canonical(mapping))
            counts["alignments_added"] += _immutable_insert(
                db, FrameworkAlignment, (mapping["alignment_id"], version), values
            )
    return counts


def read_alignments(db: Session, version: str | None = None) -> dict:
    """Read persisted metadata only; history remains addressable by registry version."""
    versions = sorted(set(db.scalars(select(FrameworkRevision.registry_version))))
    selected = version or json.loads(REGISTRY_PATH.read_text(encoding="utf-8"))["registry_version"]
    frameworks = [
        json.loads(row.payload)
        for row in db.scalars(
            select(FrameworkRevision)
            .where(FrameworkRevision.registry_version == selected)
            .order_by(FrameworkRevision.framework_id)
        )
    ]
    alignments = [
        json.loads(row.payload)
        for row in db.scalars(
            select(FrameworkAlignment)
            .where(FrameworkAlignment.registry_version == selected)
            .order_by(FrameworkAlignment.alignment_id)
        )
    ]
    return {
        "registry_version": selected,
        "available_versions": versions,
        "frameworks": frameworks,
        "alignments": alignments,
        "registry_hash": hashlib.sha256(
            canonical({"frameworks": frameworks, "alignments": alignments}).encode()
        ).hexdigest(),
        "note": "Retrospective alignment; no certification or complete framework implementation. "
        "Reference verification is separate from human mapping review and control evidence.",
    }


def _reject_change(_mapper, _connection, _target):
    raise ValueError("Governance records are append-only; publish a new registry version")


for _model in (FrameworkRevision, PolicyIdentity, FrameworkAlignment):
    event.listen(_model, "before_update", _reject_change)
    event.listen(_model, "before_delete", _reject_change)
