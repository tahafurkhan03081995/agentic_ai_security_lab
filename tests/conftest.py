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
        if usage else None,
    )
