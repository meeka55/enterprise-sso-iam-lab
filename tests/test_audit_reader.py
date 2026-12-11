
from datetime import datetime, timezone
from unittest.mock import MagicMock

from app import audit_reader


def test_audit_events_apply_filters_and_pagination(monkeypatch):
    connection = MagicMock()

    cursor = (
        connection.__enter__.return_value
        .cursor.return_value.__enter__.return_value
    )

    snapshot_id = 25

    cursor.fetchone.side_effect = [
        (snapshot_id,),
        (3, 2, 1),
    ]

    cursor.fetchall.return_value = [
        (
            12,
            datetime(2026, 12, 9, tzinfo=timezone.utc),
            "authorization",
            "denied",
            "role_check",
            "iam-admin",
            {},
        )
    ]

    monkeypatch.setattr(
        audit_reader,
        "get_audit_connection",
        lambda: connection,
    )

    start = datetime(2026, 12, 1, tzinfo=timezone.utc)
    end = datetime(2026, 12, 9, tzinfo=timezone.utc)

    result = audit_reader.get_audit_events(
        event_type="authorization",
        outcome="denied",
        start_date=start,
        end_date=end,
        page=2,
        page_size=10,
    )

    assert cursor.execute.call_count == 3

    # Query 1: Capture snapshot boundary.
    snapshot_call = cursor.execute.call_args_list[0]
    snapshot_sql = snapshot_call.args[0]
    snapshot_params = (
        snapshot_call.args[1]
        if len(snapshot_call.args) > 1
        else ()
    )

    assert "SELECT COALESCE(MAX(id), 0)" in snapshot_sql
    assert snapshot_params == ()

    # Query 2: Calculate filtered summary.
    summary_sql, summary_params = (
        cursor.execute.call_args_list[1].args
    )

    assert "COUNT(*) FILTER" in summary_sql
    assert "outcome = 'success'" in summary_sql
    assert "outcome IN ('denied', 'failure')" in summary_sql
    assert "event_type = %s" in summary_sql
    assert "outcome = %s" in summary_sql
    assert "id <= %s" in summary_sql

    assert summary_params == [
        "authorization",
        "denied",
        start,
        end,
        snapshot_id,
    ]

    # Query 3: Retrieve requested page.
    page_sql, page_params = (
        cursor.execute.call_args_list[2].args
    )

    assert "ORDER BY event_timestamp DESC, id DESC" in page_sql
    assert "LIMIT %s OFFSET %s" in page_sql
    assert "id <= %s" in page_sql

    assert page_params == [
        "authorization",
        "denied",
        start,
        end,
        snapshot_id,
        10,
        10,
    ]

    assert result["total"] == 3

    assert result["summary"] == {
        "success": 2,
        "denied_or_failure": 1,
    }

    assert result["snapshot_id"] == snapshot_id
    assert result["page"] == 2
    assert result["page_size"] == 10

    assert result["items"][0]["id"] == 12
    assert result["items"][0]["event_type"] == "authorization"


def test_audit_events_reuse_provided_snapshot(monkeypatch):
    connection = MagicMock()

    cursor = (
        connection.__enter__.return_value
        .cursor.return_value.__enter__.return_value
    )

    cursor.fetchone.return_value = (3, 2, 1)
    cursor.fetchall.return_value = []

    monkeypatch.setattr(
        audit_reader,
        "get_audit_connection",
        lambda: connection,
    )

    result = audit_reader.get_audit_events(
        page=2,
        page_size=10,
        snapshot_id=50,
    )

    assert cursor.execute.call_count == 2

    summary_sql, summary_params = (
        cursor.execute.call_args_list[0].args
    )

    assert "id <= %s" in summary_sql
    assert summary_params == [50]

    page_sql, page_params = (
        cursor.execute.call_args_list[1].args
    )

    assert "LIMIT %s OFFSET %s" in page_sql
    assert page_params == [50, 10, 10]

    assert result["snapshot_id"] == 50
    assert result["total"] == 3
