from unittest.mock import Mock

import pytest

from security_lab.chatbot import Chatbot
from security_lab.cli import main, run_cli
from security_lab.config import ConfigurationError
from security_lab.llm_client import LLMError
from security_lab.models import ChatResult, Usage


def test_commands_and_debug(fake, data):
    bot = Chatbot(fake, data)
    inputs = iter(["", "/help", "/model", "Products?", "/history", "/reset", "/wat", "/exit"])
    output = []
    run_cli(bot, "fake-model", debug=True, read=lambda _: next(inputs), write=output.append)
    rendered = "\n".join(output)
    assert "fake-model" in rendered
    assert "Assistant: Synthetic answer" in rendered
    assert "[omitted]" in rendered
    assert "SYNTHETIC BUSINESS CONTEXT" not in rendered
    assert "Unknown command" in rendered
    assert "Latency:" in rendered
    assert bot.history == []


def test_eof_is_graceful(fake, data):
    def eof(_):
        raise EOFError

    output = []
    run_cli(Chatbot(fake, data), "fake", read=eof, write=output.append)
    assert output[-1] == "Goodbye."


def test_usage_display(fake, data, monkeypatch):
    monkeypatch.setattr(fake, "complete", lambda messages: ChatResult(
        content="Synthetic answer", model="fake", latency_seconds=0.1,
        usage=Usage(prompt_tokens=2, completion_tokens=3, total_tokens=5),
    ))
    inputs = iter(["Products?", "/exit"])
    output = []
    run_cli(Chatbot(fake, data), "fake", read=lambda _: next(inputs), write=output.append)
    assert any('"total_tokens":5' in line for line in output)


def test_keyboard_interrupt(fake, data):
    def interrupt(_):
        raise KeyboardInterrupt

    output = []
    run_cli(Chatbot(fake, data), "fake", read=interrupt, write=output.append)
    assert output[-1] == "Goodbye."


@pytest.mark.parametrize("failure", [False, True])
def test_main_wiring_and_cleanup(settings, data, monkeypatch, failure):
    sdk = Mock()
    if failure:
        sdk.verify_model.side_effect = LLMError("Simulated model verification failure")
    monkeypatch.setattr("sys.argv", ["securebank"])
    monkeypatch.setattr("security_lab.cli.load_settings", lambda: settings)
    monkeypatch.setattr("security_lab.cli.load_datasets", lambda: data)
    monkeypatch.setattr("security_lab.cli.GroqClient", lambda _: sdk)
    runner = Mock()
    monkeypatch.setattr("security_lab.cli.run_cli", runner)
    assert main() == (1 if failure else 0)
    assert runner.call_count == (0 if failure else 1)
    sdk.close.assert_called_once()


def test_main_safe_configuration_error(monkeypatch, capsys):
    def invalid():
        raise ConfigurationError("Invalid configuration fields: api_key. Check .env.")

    monkeypatch.setattr("sys.argv", ["securebank"])
    monkeypatch.setattr("security_lab.cli.load_settings", invalid)
    assert main() == 1
    assert "api_key" in capsys.readouterr().out


def test_error_then_continue(fake, data, monkeypatch):
    def fail(messages):
        raise LLMError("Simulated rate limit")

    monkeypatch.setattr(fake, "complete", fail)
    inputs = iter(["Products?", "/exit"])
    output = []
    run_cli(Chatbot(fake, data), "fake", read=lambda _: next(inputs), write=output.append)
    assert "Simulated rate limit" in output
    assert output[-1] == "Goodbye."
