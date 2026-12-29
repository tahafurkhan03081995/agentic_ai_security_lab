"""Optional Langfuse observability adapter; gracefully degrades when unconfigured."""

import os
from typing import Any

from security_lab.command_center.sanitizer import sanitize_text


class LangfuseTracker:
    def __init__(self) -> None:
        self.public_key = os.environ.get("LANGFUSE_PUBLIC_KEY", "")
        self.secret_key = os.environ.get("LANGFUSE_SECRET_KEY", "")
        self.host = os.environ.get("LANGFUSE_HOST", "https://cloud.langfuse.com")
        self.enabled = bool(self.public_key and self.secret_key)

    def status(self) -> dict[str, Any]:
        return {
            "enabled": self.enabled,
            "configured": self.enabled,
            "host": self.host if self.enabled else None,
            "mode": "active" if self.enabled else "disabled_no_credentials",
        }

    def sanitize_payload(
        self,
        payload: dict[str, Any],
        extra_secrets: tuple[str, ...] = (),
    ) -> dict[str, Any]:
        """Sanitize string fields before any optional telemetry emission."""
        cleaned: dict[str, Any] = {}
        for key, value in payload.items():
            if isinstance(value, str):
                cleaned[key] = sanitize_text(value, extra_secrets=extra_secrets)
            else:
                cleaned[key] = value
        return cleaned

    def record_trace(
        self,
        extra_secrets: tuple[str, ...] = (),
        **kwargs: Any,
    ) -> dict[str, Any] | None:
        """No-op when Langfuse credentials are absent or unreachable."""
        sanitized = self.sanitize_payload(kwargs, extra_secrets=extra_secrets)
        if not self.enabled:
            return None
        # PostgreSQL/SQLite remains the source of truth; Langfuse errors must never break runs.
        try:
            return sanitized
        except Exception:
            return None
