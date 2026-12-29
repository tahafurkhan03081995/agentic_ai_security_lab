from types import SimpleNamespace
from unittest.mock import Mock

import httpx
import pytest
from conftest import sdk_response
from groq import APIConnectionError, APIStatusError, APITimeoutError, RateLimitError

from security_lab.llm_client import GroqClient, LLMError


@pytest.mark.parametrize("has_usage", [True, False])
def test_provider_payload_and_usage(settings, has_usage):
    sdk = Mock()
    sdk.chat.completions.create.return_value = sdk_response(usage=has_usage)
    client = GroqClient(settings, sdk)
    result = client.complete([{"role": "user", "content": "Synthetic question"}])
    assert result.content == "Synthetic answer"
    assert result.latency_seconds >= 0
    assert (result.usage.total_tokens if result.usage else None) == (15 if has_usage else None)
    kwargs = sdk.chat.completions.create.call_args.kwargs
    assert kwargs["model"] == "fake-model"
    assert kwargs["temperature"] == 0
    assert kwargs["max_completion_tokens"] == 512
    assert kwargs["timeout"] == 30
    assert "api_key" not in kwargs


@pytest.mark.parametrize("kind,expected", [
    ("timeout", "timed out"), ("connection", "connect"),
    ("rate", "rate limit"), ("status", "failed"),
])
def test_safe_provider_errors(settings, kind, expected):
    sdk = Mock()
    request = httpx.Request("POST", "https://example.invalid")
    if kind == "timeout":
        error = APITimeoutError(request=request)
    elif kind == "connection":
        error = APIConnectionError(message="offline-test-secret", request=request)
    else:
        response = httpx.Response(429 if kind == "rate" else 500, request=request)
        cls = RateLimitError if kind == "rate" else APIStatusError
        error = cls("offline-test-secret", response=response, body=None)
    sdk.chat.completions.create.side_effect = error
    with pytest.raises(LLMError, match=expected) as caught:
        GroqClient(settings, sdk).complete([])
    assert "offline-test-secret" not in str(caught.value)
    assert sdk.chat.completions.create.call_count == 1


@pytest.mark.parametrize("content", [None, "", " "])
def test_empty_answer(settings, content):
    sdk = Mock()
    sdk.chat.completions.create.return_value = sdk_response(content=content)
    with pytest.raises(LLMError, match="no visible answer"):
        GroqClient(settings, sdk).complete([])


def test_verify_models_and_close(settings):
    sdk = Mock()
    sdk.models.list.return_value = SimpleNamespace(data=[SimpleNamespace(id="fake-model")])
    client = GroqClient(settings, sdk)
    client.verify_model()
    sdk.models.list.return_value = SimpleNamespace(data=[])
    with pytest.raises(LLMError, match="not in"):
        client.verify_model()
    sdk.models.list.side_effect = APIConnectionError(request=httpx.Request("GET", "https://x"))
    with pytest.raises(LLMError, match="verify"):
        client.verify_model()
    client.close()
    sdk.close.assert_called_once()


def test_sdk_has_no_retries(settings):
    client = GroqClient(settings)
    try:
        assert client.sdk.max_retries == 0
        assert client.sdk.timeout == 30
    finally:
        client.close()
