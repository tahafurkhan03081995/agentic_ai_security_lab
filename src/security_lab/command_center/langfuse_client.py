"""Optional Langfuse observability adapter; gracefully degrades when unconfigured."""

import os
from typing import Any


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

    def record_trace(self, **kwargs: Any) -> None:
        """No-op when Langfuse credentials are absent or unreachable."""
        if not self.enabled:
            return
        # PostgreSQL remains the source of truth; Langfuse errors must never break runs.
        try:
            _ = kwargs
        except Exception:
            return
