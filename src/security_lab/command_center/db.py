"""Database engine and session helpers (PostgreSQL preferred, local SQLite fallback)."""

import os
from collections.abc import Generator
from pathlib import Path

from sqlalchemy import create_engine
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session, sessionmaker

from security_lab.command_center.entities import Base
from security_lab.config import ROOT


def resolve_database_url(database_url: str | None = None) -> tuple[str, str]:
    """Return (url, backend_label). Uses DATABASE_URL (PostgreSQL/Neon) or local SQLite."""
    url = database_url or os.environ.get("DATABASE_URL")
    if url:
        label = "postgresql" if "postgres" in url.lower() else "custom"
        return url, label
    db_dir = ROOT / "data"
    db_dir.mkdir(parents=True, exist_ok=True)
    db_path = db_dir / "security_lab.db"
    return f"sqlite:///{db_path.as_posix()}", "sqlite_local"


def create_db_engine(database_url: str | None = None) -> Engine:
    url, _ = resolve_database_url(database_url)
    connect_args = {"check_same_thread": False} if url.startswith("sqlite") else {}
    return create_engine(url, connect_args=connect_args, future=True)


def init_db(engine: Engine) -> None:
    Base.metadata.create_all(bind=engine)


class Database:
    def __init__(self, database_url: str | None = None):
        self.url, self.backend = resolve_database_url(database_url)
        self.engine = create_db_engine(self.url)
        self.SessionLocal = sessionmaker(bind=self.engine, expire_on_commit=False, future=True)
        init_db(self.engine)

    def session(self) -> Generator[Session, None, None]:
        db = self.SessionLocal()
        try:
            yield db
        finally:
            db.close()

    def close(self) -> None:
        self.engine.dispose()


def sqlite_url_for_path(path: Path) -> str:
    return f"sqlite:///{path.as_posix()}"
