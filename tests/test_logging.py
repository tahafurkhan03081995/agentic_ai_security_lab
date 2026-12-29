import logging

from security_lab.logging_utils import SecretFilter, configure_logging


def test_redaction_and_trace_removal():
    record = logging.LogRecord("test", logging.INFO, "", 0, "key=%s", ("dummy-secret",), None)
    record.exc_text = "dummy-secret"
    record.stack_info = "dummy-secret"
    SecretFilter(["dummy-secret"]).filter(record)
    assert record.getMessage() == "key=[REDACTED]"
    assert record.exc_text is None
    assert record.stack_info is None


def test_logger_never_emits_secret(capsys):
    configure_logging("DEBUG", "dummy-secret")
    logging.getLogger("security_lab.test").error("key %s", "dummy-secret")
    logging.getLogger("httpx").debug("Authorization dummy-secret")
    output = capsys.readouterr().err
    assert "dummy-secret" not in output
    assert "[REDACTED]" in output
