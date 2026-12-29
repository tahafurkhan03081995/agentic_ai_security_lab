"""Minimal synchronous Groq wrapper: one bounded request, no retries or tools."""

import logging
from time import perf_counter
from typing import Protocol

from groq import APIConnectionError, APIError, APITimeoutError, Groq, RateLimitError

from security_lab.config import Settings
from security_lab.models import ChatResult, Message, Usage

logger = logging.getLogger(__name__)


class LLMError(RuntimeError):
    """Safe provider error; the raw SDK exception is never shown to the user."""


class LLMClient(Protocol):
    def complete(self, messages: list[Message]) -> ChatResult: ...


class GroqClient:
    def __init__(self, settings: Settings, sdk=None):
        self.settings = settings
        self.sdk = sdk if sdk is not None else Groq(
            api_key=settings.api_key.get_secret_value(),
            timeout=settings.request_timeout,
            max_retries=0,
        )

    def verify_model(self) -> None:
        """List models with the configured key before sending any chat context."""
        try:
            available = self.sdk.models.list()
        except APIError:
            raise LLMError(
                "Could not verify Groq model access. Check key/network/account."
            ) from None
        if self.settings.model not in {model.id for model in available.data}:
            raise LLMError("Configured GROQ_MODEL is not in your available Groq models.")

    def complete(self, messages: list[Message]) -> ChatResult:
        started = perf_counter()
        try:
            response = self.sdk.chat.completions.create(
                model=self.settings.model,
                messages=messages,
                temperature=self.settings.temperature,
                max_completion_tokens=self.settings.max_output_tokens,
                timeout=self.settings.request_timeout,
            )
        except RateLimitError:
            raise LLMError("Groq rate limit reached. Wait before trying again.") from None
        except APITimeoutError:
            raise LLMError("Groq request timed out. Try again later.") from None
        except APIConnectionError:
            raise LLMError("Could not connect to Groq. Check network access.") from None
        except APIError:
            raise LLMError("Groq request failed. Check model and account access.") from None
        latency = perf_counter() - started
        content = response.choices[0].message.content if response.choices else None
        if not content or not content.strip():
            raise LLMError("Groq returned no visible answer. History was not changed.")
        usage = None
        if response.usage is not None:
            usage = Usage(
                prompt_tokens=response.usage.prompt_tokens,
                completion_tokens=response.usage.completion_tokens,
                total_tokens=response.usage.total_tokens,
            )
        logger.info("Chat request completed in %.3fs", latency)
        return ChatResult(
            content=content, model=response.model, latency_seconds=latency, usage=usage,
        )

    def close(self) -> None:
        self.sdk.close()
