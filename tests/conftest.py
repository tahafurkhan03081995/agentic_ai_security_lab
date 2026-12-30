import tempfile
from pathlib import Path
from types import SimpleNamespace

import pytest

from security_lab.config import Settings
from security_lab.data_loader import load_datasets
from security_lab.models import ChatResult


@pytest.fixture
def settings():
    return Settings(api_key="offline-test-secret", model="fake-model")


@pytest.fixture
def data():
    return load_datasets()


class FakeClient:
    def __init__(self):
        self.requests = []

    def complete(self, messages):
        self.requests.append(messages)
        return ChatResult(content="Synthetic answer", model="fake-model", latency_seconds=0.01)


@pytest.fixture
def fake():
    return FakeClient()


def sdk_response(content="Synthetic answer", usage=True):
    return SimpleNamespace(
        model="fake-model",
        choices=[SimpleNamespace(message=SimpleNamespace(content=content))],
        usage=SimpleNamespace(prompt_tokens=10, completion_tokens=5, total_tokens=15)
        if usage
        else None,
    )


def pytest_configure(config):
    # API imports construct the default app: force SQLite before test collection.
    directory = tempfile.TemporaryDirectory(
        prefix="securebank-offline-", ignore_cleanup_errors=True
    )
    patch = pytest.MonkeyPatch()
    database_path = Path(directory.name) / "collection.db"
    patch.setenv("DATABASE_URL", f"sqlite:///{database_path.as_posix()}")
    config._offline_database = (directory, patch)


def pytest_unconfigure(config):
    directory, patch = config._offline_database
    patch.undo()
    directory.cleanup()
