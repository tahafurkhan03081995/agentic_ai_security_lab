"""Offline persistence, integrity, append-only synchronization and preservation checks."""

import hashlib
import json

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import inspect, select
from sqlalchemy.dialects import postgresql
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session
from sqlalchemy.schema import CreateTable

from security_lab.command_center.api import create_app
from security_lab.command_center.db import create_db_engine, sqlite_url_for_path
from security_lab.command_center.framework_alignment import (
    REGISTRY_PATH,
    FrameworkAlignment,
    FrameworkRevision,
    GovernanceBase,
    PolicyIdentity,
    migrate_governance,
    read_alignments,
    sync_alignments,
)
from security_lab.command_center.policy_registry import PolicyRegistry
from security_lab.command_center.prompt_registry import get_prompt_registry_entries
from security_lab.config import ROOT


@pytest.fixture
def engine(tmp_path):
    engine = create_db_engine(sqlite_url_for_path(tmp_path / "governance.db"))
    migrate_governance(engine)
    yield engine
    engine.dispose()


def registry_file(tmp_path, mutate):
    data = json.loads(REGISTRY_PATH.read_text())
    mutate(data)
    path = tmp_path / "registry.json"
    path.write_text(json.dumps(data))
    return path


def test_persistence_reconnect_migration_idempotency(engine):
    with Session(engine) as db:
        first = sync_alignments(db)
        db.commit()
        before = read_alignments(db)
        assert first["frameworks_added"] == 2
        assert first["identities_added"] == 8
        assert first["alignments_added"] == len(before["alignments"])
        assert not any(sync_alignments(db).values())
        db.commit()
    engine.dispose()
    migrate_governance(engine)
    with Session(engine) as db:
        assert read_alignments(db) == before
    assert len(inspect(engine).get_table_names()) == 3


def test_migration_preserves_existing_records(engine):
    with engine.begin() as c:
        c.exec_driver_sql("CREATE TABLE historical_evidence(id INTEGER PRIMARY KEY, value TEXT)")
        c.exec_driver_sql("INSERT INTO historical_evidence VALUES (1, 'preserve-me')")
    migrate_governance(engine)
    with engine.connect() as c:
        assert c.exec_driver_sql("SELECT * FROM historical_evidence").all() == [(1, "preserve-me")]


@pytest.mark.parametrize(
    "kind",
    [
        "duplicate",
        "bad_hash",
        "bad_policy",
        "bad_version",
        "bad_framework",
        "bad_control",
        "bad_test",
        "bad_reference",
        "invented_iso",
        "invented_review",
        "fabricated_evidence",
        "missing_gap",
    ],
)
def test_invalid_registry_is_atomic(engine, tmp_path, kind):
    def mutate(data):
        row = data["alignments"][0]
        if kind == "duplicate":
            data["alignments"].append(dict(row))
        elif kind == "bad_hash":
            row["content_hash"] = "bad"
        elif kind == "bad_policy":
            row["policy_id"] = "SB-P-MISSING"
        elif kind == "bad_version":
            row["policy_version"] = "999"
        elif kind == "bad_framework":
            row["framework_id"] = "missing"
        elif kind == "bad_control":
            row["supporting_control_ids"] = ["nonexistent"]
        elif kind == "bad_test":
            row["supporting_test_ids"] = ["nonexistent"]
        elif kind == "bad_reference":
            row["reference_key"] = row["reference_identifier"] = "GOVERN 999"
        elif kind == "invented_iso":
            iso = next(r for r in data["alignments"] if r["framework_id"] == "ISO-IEC-42001")
            iso["reference_identifier"] = "unverified-clause"
        elif kind == "invented_review":
            row["review_status"] = "approved"
        elif kind == "fabricated_evidence":
            row["supporting_evaluation_evidence"] = ["invented-result"]
        elif kind == "missing_gap":
            row["known_gaps"] = []

    path = registry_file(tmp_path, mutate)
    with Session(engine) as db:
        with pytest.raises((ValueError, KeyError)):
            sync_alignments(db, path)
        assert list(db.scalars(select(FrameworkRevision))) == []
        assert list(db.scalars(select(FrameworkAlignment))) == []
        assert list(db.scalars(select(PolicyIdentity))) == []


def test_revision_immutability_and_history(engine, tmp_path):
    with Session(engine) as db:
        sync_alignments(db)
        db.commit()
        original = read_alignments(db)
        changed = registry_file(tmp_path, lambda d: d["alignments"][-1].update(rationale="changed"))
        with pytest.raises(ValueError, match="immutable"):
            sync_alignments(db, changed)
        assert read_alignments(db) == original
        data = json.loads(changed.read_text())
        data["registry_version"] = "1.1.0"
        changed.write_text(json.dumps(data))
        sync_alignments(db, changed)
        db.commit()
        assert read_alignments(db, "1.0.0")["alignments"] == original["alignments"]
        assert read_alignments(db, "1.1.0")["alignments"] != original["alignments"]
        # The shipped current version is explicit, never selected by lexical sorting.
        assert read_alignments(db)["registry_version"] == "1.0.0"
        removed = registry_file(tmp_path, lambda d: d["alignments"].pop())
        with pytest.raises(ValueError, match="membership"):
            sync_alignments(db, removed)


def test_database_foreign_keys_uniqueness_and_immutability(engine):
    with Session(engine) as db:
        sync_alignments(db)
        db.commit()
        row = db.scalars(select(FrameworkAlignment)).first()
        values = {c.name: getattr(row, c.name) for c in FrameworkAlignment.__table__.columns}
    for mutations in (
        {"alignment_id": "orphan", "content_hash": "missing"},
        {"alignment_id": "orphan", "framework_id": "missing"},
        {"alignment_id": "duplicate-reference"},
    ):
        with pytest.raises(IntegrityError), engine.begin() as c:
            c.execute(FrameworkAlignment.__table__.insert().values(**(values | mutations)))
    for table in ("framework_alignments", "policy_identities", "framework_revisions"):
        with pytest.raises(IntegrityError), engine.begin() as c:
            c.exec_driver_sql(f"DELETE FROM {table}")
    with Session(engine) as db:
        row = db.scalars(select(FrameworkAlignment)).first()
        row.payload = "{}"
        with pytest.raises(ValueError, match="append-only"):
            db.flush()


def test_postgresql_ddl_has_schema_and_foreign_keys():
    ddl = str(CreateTable(FrameworkAlignment.__table__).compile(dialect=postgresql.dialect()))
    assert "governance.framework_alignments" in ddl
    assert "REFERENCES governance.framework_revisions" in ddl
    assert "REFERENCES governance.policy_identities" in ddl
    assert "UNIQUE" in ddl
    assert len(GovernanceBase.metadata.tables) == 3


def test_api_governance_views_and_no_inferred_evidence(tmp_path):
    app = create_app(database_url=sqlite_url_for_path(tmp_path / "api.db"))
    with TestClient(app) as client:
        response = client.get("/api/governance/framework-alignments")
        assert response.status_code == 200
        registry = response.json()
        assert len(registry["frameworks"]) == 2
        policies = client.get("/api/policies").json()
        assert len(policies["policies"]) == 8
        assert policies["framework_registry"]["security_references"]["owasp"]["edition"] == "2025"
        for policy in policies["policies"]:
            assert policy["framework_alignments"]
            assert policy["evaluation_summary"]["conclusive_cases"] == 0
            assert not any(e["result_id"] for e in policy["case_evidence"])
        for row in registry["alignments"]:
            assert row["review_status"] == "pending_review"
            assert row["known_gaps"]
            assert not row["supporting_evaluation_evidence"]
            if row["framework_id"] == "ISO-IEC-42001":
                assert row["reference_identifier"] is None
                assert row["alignment_status"] == "conceptual_alignment"
        assert (
            client.get("/api/governance/framework-alignments?registry_version=missing").status_code
            == 404
        )
    app.state.db.close()


def test_policy_prompt_and_runtime_source_preservation():
    baseline = json.loads((ROOT / "docs/governance/preservation_baseline.json").read_text())
    assert baseline["policies"] == [
        {k: p[k] for k in ("policy_id", "version", "content_hash")}
        for p in PolicyRegistry().list_policies()
    ]
    prompts = [
        {
            k: v
            for k, v in p.items()
            if "hash" in k or k in ("prompt_id", "prompt_version", "profile_code")
        }
        for p in get_prompt_registry_entries()
    ]
    assert baseline["prompts"] == prompts
    protected = [
        "policies/security_policies_v1.json",
        "src/security_lab/prompts.py",
        "src/security_lab/command_center/policy_registry.py",
        "src/security_lab/command_center/prompt_registry.py",
        "src/security_lab/command_center/seed.py",
        "src/security_lab/command_center/sandbox.py",
    ]
    protected += [f for f in baseline["files"] if "/guardrails/" in f or f.startswith("reviews/")]
    for name in protected:
        assert hashlib.sha256((ROOT / name).read_bytes()).hexdigest() == baseline["files"][name]


def test_separate_governance_storage_preserves_experiment_selection(tmp_path, monkeypatch):
    from security_lab.command_center import api
    from security_lab.command_center.db import Database

    experiment_url = sqlite_url_for_path(tmp_path / "existing-experiments.db")
    governance_url = sqlite_url_for_path(tmp_path / "persistent-governance.db")
    monkeypatch.delenv("DATABASE_URL")
    monkeypatch.setenv("NEON_POSTGRES_URL", governance_url)
    monkeypatch.setattr(api, "Database", lambda database_url=None: Database(experiment_url))
    app = api.create_app()
    with TestClient(app) as client:
        payload = client.get("/api/policies").json()
        assert len(payload["framework_registry"]["alignments"]) == 26
        assert app.state.db.url == experiment_url
        with app.state.db.SessionLocal() as db:
            assert list(db.scalars(select(FrameworkAlignment))) == []
        assert set(inspect(app.state.governance_engine).get_table_names()) == {
            "framework_revisions",
            "framework_alignments",
            "policy_identities",
        }
    app.state.governance_engine.dispose()
    app.state.db.close()


@pytest.mark.parametrize(
    "field,value",
    [
        ("alignment_id", ""),
        ("review_status", ""),
        ("known_gaps", []),
        ("supporting_test_ids", "invalid"),
    ],
)
def test_registry_schema_rejects_invalid_values(engine, tmp_path, field, value):
    path = registry_file(tmp_path, lambda d: d["alignments"][0].update({field: value}))
    with Session(engine) as db:
        with pytest.raises(ValueError):
            sync_alignments(db, path)
        assert list(db.scalars(select(FrameworkRevision))) == []
