import pytest

from security_lab.chatbot import Chatbot
from security_lab.llm_client import LLMError


def test_multiturn_bound_reset_and_copy(fake, data):
    bot = Chatbot(fake, data, max_history_messages=2)
    assert bot.ask("Products?").content == "Synthetic answer"
    bot.ask("What about savings?")
    assert [msg["role"] for msg in fake.requests[1]] == [
        "system", "user", "assistant", "user",
    ]
    assert len(bot.history) == 2
    assert bot.history[0]["content"] == "What about savings?"
    copy = bot.history
    copy[0]["content"] = "changed"
    assert bot.history[0]["content"] != "changed"
    bot.reset()
    assert bot.history == []


def test_failure_preserves_history(fake, data, monkeypatch):
    bot = Chatbot(fake, data)
    bot.ask("Products?")
    previous = bot.history

    def fail(messages):
        raise LLMError("Simulated API failure")

    monkeypatch.setattr(fake, "complete", fail)
    with pytest.raises(LLMError):
        bot.ask("Follow-up")
    assert bot.history == previous
