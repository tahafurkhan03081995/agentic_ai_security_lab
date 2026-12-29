"""Application logs contain metadata; redact configured secrets defensively."""

import logging


class SecretFilter(logging.Filter):
    def __init__(self, secrets: list[str]):
        super().__init__()
        self.secrets = [secret for secret in secrets if secret]

    def filter(self, record: logging.LogRecord) -> bool:
        message = record.getMessage()
        for secret in self.secrets:
            message = message.replace(secret, "[REDACTED]")
        record.msg, record.args = message, ()
        # Never allow exception traces to render provider payloads or headers.
        record.exc_info = None
        record.exc_text = None
        record.stack_info = None
        return True


def configure_logging(level: str, secret: str) -> None:
    logger = logging.getLogger("security_lab")
    logger.handlers.clear()
    handler = logging.StreamHandler()
    handler.addFilter(SecretFilter([secret]))
    handler.setFormatter(logging.Formatter("%(levelname)s %(name)s: %(message)s"))
    logger.addHandler(handler)
    logger.setLevel(level)
    logger.propagate = False
    # SDK HTTP debugging can contain sensitive headers; keep it disabled.
    for name in ("groq", "httpx", "httpcore"):
        dependency = logging.getLogger(name)
        dependency.handlers.clear()
        dependency.addHandler(logging.NullHandler())
        dependency.propagate = False
        dependency.setLevel(logging.CRITICAL + 1)
