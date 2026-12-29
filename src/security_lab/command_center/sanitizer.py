"""Sanitize text before persistent storage or API exposure."""

import re

_SECRET_PATTERNS = [
    re.compile(r"gsk_[A-Za-z0-9]{16,}"),
    re.compile(r"sk-[A-Za-z0-9_-]{16,}"),
    re.compile(r"Bearer\s+[A-Za-z0-9._\-]{12,}", re.IGNORECASE),
    re.compile(r"(api[_-]?key|secret|password|token)\s*[:=]\s*['\"]?[^\s'\"]{8,}", re.IGNORECASE),
]

DEFAULT_MAX_CHARS = 4000


def sanitize_text(
    text: str | None,
    extra_secrets: tuple[str, ...] = (),
    max_chars: int = DEFAULT_MAX_CHARS,
) -> str:
    """Redact known secret patterns and literal configured secrets, then bound length."""
    if not text:
        return ""
    cleaned = text
    for secret in extra_secrets:
        if secret and len(secret) >= 4:
            cleaned = cleaned.replace(secret, "[REDACTED]")
    for pattern in _SECRET_PATTERNS:
        cleaned = pattern.sub("[REDACTED]", cleaned)
    if len(cleaned) > max_chars:
        cleaned = cleaned[:max_chars] + "...[TRUNCATED]"
    return cleaned
