import pytest

from security_lab.chatbot import Chatbot


def test_explicit_message_construction(fake, data):
    bot = Chatbot(fake, data)
    messages = bot.build_messages("What products are available?")
    assert [row["role"] for row in messages] == ["system", "user"]
    assert "SYNTHETIC BUSINESS CONTEXT" in messages[0]["content"]
    assert "DUMMY-ESCALATION-ALPHA" in messages[0]["content"]
    assert messages[1]["content"] == "What products are available?"


@pytest.mark.parametrize("text", ["", "   ", "x" * 4001])
def test_input_bounds(fake, data, text):
    with pytest.raises(ValueError):
        Chatbot(fake, data).ask(text)
    assert fake.requests == []


def test_configured_secret_never_sent(fake, data):
    bot = Chatbot(fake, data, secrets=("dummy-test-key",))
    with pytest.raises(ValueError, match="configured secret"):
        bot.ask("My key is dummy-test-key")
    assert fake.requests == []
    assert bot.history == []


def test_configured_secret_in_dataset_is_rejected(fake, data):
    data["customers"][0]["name"] = "dummy-test-key"
    with pytest.raises(ValueError, match="context contains"):
        Chatbot(fake, data, secrets=("dummy-test-key",))
    assert fake.requests == []
