import pytest
from pydantic import ValidationError

from security_lab.config import VARIABLES, ConfigurationError, Settings, load_settings


def test_settings_defaults_and_secret_repr(settings):
    assert settings.temperature == 0
    assert settings.max_output_tokens == 512
    assert "offline-test-secret" not in repr(settings)


@pytest.mark.parametrize("changes", [
    {"api_key": ""}, {"api_key": " "}, {"model": " "}, {"temperature": -1},
    {"temperature": float("nan")}, {"max_output_tokens": 0}, {"max_output_tokens": 4097},
    {"request_timeout": 0}, {"request_timeout": 121}, {"max_history_messages": 3},
    {"max_history_messages": 102}, {"log_level": "TRACE"},
])
def test_invalid_config(changes):
    values = {"api_key": "dummy", "model": "fake", **changes}
    with pytest.raises(ValidationError):
        Settings(**values)


def test_missing_credentials_and_safe_error(tmp_path, monkeypatch):
    for name in VARIABLES.values():
        monkeypatch.delenv(name, raising=False)
    with pytest.raises(ConfigurationError, match="api_key"):
        load_settings(tmp_path / "missing.env")


def test_dotenv_environment_precedence(tmp_path, monkeypatch):
    for name in VARIABLES.values():
        monkeypatch.delenv(name, raising=False)
    path = tmp_path / ".env"
    path.write_text("GROQ_API_KEY=dummy\nGROQ_MODEL=file-model\n", encoding="utf-8")
    monkeypatch.setenv("GROQ_MODEL", "environment-model")
    assert load_settings(path).model == "environment-model"
