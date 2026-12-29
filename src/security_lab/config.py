"""Explicit configuration loading; no environment values are sent to the model."""

import os
from pathlib import Path
from typing import Literal

from dotenv import dotenv_values
from pydantic import BaseModel, ConfigDict, Field, SecretStr, ValidationError, field_validator

ROOT = Path(__file__).resolve().parents[2]


class ConfigurationError(ValueError):
    """Safe configuration error for terminal display."""


class Settings(BaseModel):
    model_config = ConfigDict(hide_input_in_errors=True, extra="forbid")

    api_key: SecretStr
    model: str = Field(min_length=1, max_length=200)
    temperature: float = Field(default=0.0, ge=0, le=2, allow_inf_nan=False)
    max_output_tokens: int = Field(default=512, ge=1, le=4096)
    request_timeout: float = Field(default=30, gt=0, le=120, allow_inf_nan=False)
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"] = "INFO"
    max_history_messages: int = Field(default=20, ge=2, le=100)

    @field_validator("api_key")
    @classmethod
    def nonempty_key(cls, value: SecretStr) -> SecretStr:
        if not value.get_secret_value().strip():
            raise ValueError("GROQ_API_KEY is required")
        return value

    @field_validator("model")
    @classmethod
    def nonblank_model(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("GROQ_MODEL is required")
        return value.strip()

    @field_validator("max_history_messages")
    @classmethod
    def complete_turns(cls, value: int) -> int:
        if value % 2:
            raise ValueError("History limit must be even to preserve complete turns")
        return value


VARIABLES = {
    "api_key": "GROQ_API_KEY",
    "model": "GROQ_MODEL",
    "temperature": "LAB_TEMPERATURE",
    "max_output_tokens": "LAB_MAX_OUTPUT_TOKENS",
    "request_timeout": "LAB_REQUEST_TIMEOUT",
    "log_level": "LAB_LOG_LEVEL",
    "max_history_messages": "LAB_MAX_HISTORY_MESSAGES",
}


def load_settings(env_file: Path = ROOT / ".env") -> Settings:
    """Read .env, with explicit process environment variables taking precedence."""
    values = {**dotenv_values(env_file), **os.environ}
    supplied = {field: values[name] for field, name in VARIABLES.items() if name in values}
    try:
        return Settings(**supplied)
    except ValidationError as exc:
        fields = ", ".join(sorted({str(error["loc"][0]) for error in exc.errors()}))
        raise ConfigurationError(f"Invalid configuration fields: {fields}. Check .env.") from None
