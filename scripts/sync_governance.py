"""Apply only additive governance DDL/import and verify unrelated rows without exposing credentials.

Run: python scripts/sync_governance.py
Uses DATABASE_URL or NEON_POSTGRES_URL through existing database configuration.
Never initializes/seeds experiments or calls an LLM.
"""

import json
import sys
from pathlib import Path

from dotenv import dotenv_values
from sqlalchemy import inspect, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from security_lab.command_center.db import create_db_engine, resolve_database_url
from security_lab.command_center.framework_alignment import (
    FrameworkAlignment,
    migrate_governance,
    read_alignments,
    sync_alignments,
)
from security_lab.config import ROOT


def fingerprint(connection, schema):
    """Hash existing rows inside PostgreSQL; return counts/digests, never row content."""
    result = {}
    quote = connection.dialect.identifier_preparer.quote
    for name in inspect(connection).get_table_names(schema=schema):
        qualified = f"{quote(schema)}.{quote(name)}"
        statement = f"""
            WITH row_hashes AS (
                SELECT encode(sha256(convert_to(row_to_json(record)::text, 'UTF8')), 'hex')
                    AS digest FROM {qualified} AS record
            )
            SELECT count(*), encode(sha256(convert_to(
                coalesce(string_agg(digest, '' ORDER BY digest), ''), 'UTF8')), 'hex')
            FROM row_hashes
        """
        count, digest = connection.exec_driver_sql(statement).one()
        result[name] = {"rows": count, "sha256": digest}
    return result


def fingerprint_existing_schemas(connection):
    schemas = [
        s
        for s in inspect(connection).get_schema_names()
        if s not in {"governance", "information_schema", "pg_catalog"} and not s.startswith("pg_")
    ]
    result = {}
    for schema in schemas:
        result[schema] = fingerprint(connection, schema)
        print(f"Preservation fingerprint completed for schema {schema}.", flush=True)
    return result


def verify_relational_constraints(session):
    row = session.scalars(select(FrameworkAlignment)).first()
    values = {c.name: getattr(row, c.name) for c in FrameworkAlignment.__table__.columns}
    for mutation in (
        {"alignment_id": "constraint-probe", "content_hash": "missing"},
        {"alignment_id": "constraint-probe", "framework_id": "missing"},
        {"alignment_id": "constraint-probe"},
    ):
        try:
            with session.begin_nested():
                session.execute(FrameworkAlignment.__table__.insert().values(**(values | mutation)))
                raise ValueError("Invalid governance relationship was accepted")
        except IntegrityError:
            pass
    return True


def main():
    engine = None
    try:
        values = dotenv_values(ROOT / ".env")
        configured = values.get("NEON_POSTGRES_URL") or values.get("DATABASE_URL")
        url, backend = resolve_database_url(configured)
        if backend != "postgresql":
            print("PostgreSQL URL is not configured; no database was modified.")
            return 2
        engine = create_db_engine(url)
        # One consistent snapshot prevents unrelated concurrent writes from looking like corruption.
        with engine.connect().execution_options(isolation_level="REPEATABLE READ") as connection:
            with connection.begin():
                connection.exec_driver_sql("SET LOCAL statement_timeout='60000'")
                before = fingerprint_existing_schemas(connection)
                with Session(bind=connection, join_transaction_mode="create_savepoint") as session:
                    # Failed validation rolls back schema creation and the import.
                    from sqlalchemy.schema import CreateSchema

                    from security_lab.command_center.framework_alignment import GovernanceBase

                    connection.execute(CreateSchema("governance", if_not_exists=True))
                    GovernanceBase.metadata.create_all(connection)
                    first = sync_alignments(session)
                    session.commit()
                    second = sync_alignments(session)
                    session.commit()
                    constraints_verified = verify_relational_constraints(session)
                    persisted = read_alignments(session)
                after = fingerprint_existing_schemas(connection)
                if before != after or any(second.values()):
                    raise ValueError("Preservation or idempotency verification failed")
        # Verify committed persistence through a new connection and rerun additive migration.
        migrate_governance(engine)
        with Session(engine) as session:
            reloaded = read_alignments(session)
            if reloaded != persisted:
                raise ValueError("Committed governance persistence differs")
        report = {
            "backend": "postgresql",
            "fingerprint_method": "Server SHA256 of sorted row-JSON SHA256 digests",
            "schema": "governance",
            "first_sync": first,
            "second_sync": second,
            "registry_version": reloaded["registry_version"],
            "registry_hash": reloaded["registry_hash"],
            "persisted_frameworks": len(reloaded["frameworks"]),
            "persisted_alignments": len(reloaded["alignments"]),
            "existing_schemas_before": before,
            "existing_schemas_after": after,
            "historical_rows_unchanged": before == after,
            "reconnect_persistence_verified": True,
            "foreign_keys_and_uniqueness_verified": constraints_verified,
        }
        Path("docs/governance/postgresql_validation.json").write_text(
            json.dumps(report, indent=2) + "\n", encoding="utf-8"
        )
        print("PostgreSQL governance schema synchronized; persistence and idempotency verified.")
        return 0
    except Exception as exc:
        # Driver exceptions can include URLs or connection parameters. Output only exception type.
        print(f"Governance migration failed ({type(exc).__name__}); connection details withheld.")
        return 1
    finally:
        if engine is not None:
            engine.dispose()


if __name__ == "__main__":
    sys.exit(main())
