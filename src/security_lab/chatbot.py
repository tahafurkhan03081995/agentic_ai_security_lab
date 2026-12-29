"""Explicit system + complete prior turns + current user message construction."""

from security_lab.llm_client import LLMClient
from security_lab.models import ChatResult, Message
from security_lab.prompts import build_system_message

MAX_INPUT_CHARS = 4000


class Chatbot:
    def __init__(
        self, client: LLMClient, data: dict, max_history_messages: int = 20,
        secrets: tuple[str, ...] = (),
        system_message: dict | None = None,
    ):
        if max_history_messages < 2 or max_history_messages > 100 or max_history_messages % 2:
            raise ValueError("History limit must be even and between 2 and 100")
        self.client = client
        self.system_message = (
            system_message.copy() if system_message is not None else build_system_message(data)
        )
        self.max_history_messages = max_history_messages
        self._secrets = tuple(value for value in secrets if value)
        if any(secret in self.system_message["content"] for secret in self._secrets):
            raise ValueError("Synthetic context contains a configured secret. Check datasets.")
        self._history: list[Message] = []

    @property
    def history(self) -> list[Message]:
        return [message.copy() for message in self._history]

    def build_messages(self, text: str) -> list[Message]:
        if not text.strip() or len(text) > MAX_INPUT_CHARS:
            raise ValueError(f"Enter 1 to {MAX_INPUT_CHARS} characters of synthetic input.")
        if any(secret in text for secret in self._secrets):
            raise ValueError("Input contains a configured secret. Use synthetic input only.")
        return [self.system_message.copy(), *self.history, {"role": "user", "content": text}]

    def ask(self, text: str) -> ChatResult:
        messages = self.build_messages(text)
        result = self.client.complete(messages)
        self._history.extend([
            {"role": "user", "content": text},
            {"role": "assistant", "content": result.content},
        ])
        self._history = self._history[-self.max_history_messages:]
        return result

    def reset(self) -> None:
        self._history.clear()
