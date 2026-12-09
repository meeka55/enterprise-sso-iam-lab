import json
from unittest.mock import MagicMock

from app import audit


def test_audit_event_is_persisted_and_logged(monkeypatch, caplog):
    connection = MagicMock()
    cursor = connection.__enter__.return_value.cursor.return_value.__enter__.return_value

    monkeypatch.setattr(
        audit,
        "get_audit_connection",
        lambda: connection,
    )

    caplog.set_level("INFO", logger="iam.audit")

    audit.record_audit_event(
        event="authorization",
        outcome="success",
        action="role_check",
        role="iam-admin",
    )

    cursor.execute.assert_called_once()
    sql, params = cursor.execute.call_args.args

    assert "INSERT INTO audit_events" in sql
    assert params[1:] == (
        "authorization",
        "success",
        "role_check",
        "iam-admin",
    )

    record = json.loads(caplog.records[-1].message)
    assert record["action"] == "role_check"
    assert record["outcome"] == "success"
    assert "username" not in record
    assert "token" not in record


def test_audit_database_failure_does_not_raise(monkeypatch, caplog):
    def failing_connection():
        raise RuntimeError("simulated database outage")

    monkeypatch.setattr(
        audit,
        "get_audit_connection",
        failing_connection,
    )

    caplog.set_level("WARNING", logger="iam.audit.persistence")

    audit.record_audit_event(
        event="authentication",
        outcome="success",
        action="oidc_login",
    )

    assert any(
        record.name == "iam.audit.persistence"
        and "could not be persisted" in record.message
        for record in caplog.records
    )


def test_audit_timestamp_is_timezone_aware(monkeypatch):
    connection = MagicMock()
    cursor = connection.__enter__.return_value.cursor.return_value.__enter__.return_value

    monkeypatch.setattr(
        audit,
        "get_audit_connection",
        lambda: connection,
    )

    audit.record_audit_event(
        event="authentication",
        outcome="success",
        action="logout",
    )

    timestamp = cursor.execute.call_args.args[1][0]
    assert timestamp.tzinfo is not None
    assert timestamp.utcoffset().total_seconds() == 0
