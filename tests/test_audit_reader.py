from datetime import datetime, timezone
from unittest.mock import MagicMock

from app import audit_reader


def test_audit_events_apply_filters_and_pagination(monkeypatch):
    connection = MagicMock()
    cursor = (
        connection.__enter__.return_value
        .cursor.return_value.__enter__.return_value
    )

    cursor.fetchone.return_value = (3,)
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

    assert cursor.execute.call_count == 2

    count_sql, count_params = cursor.execute.call_args_list[0].args
    page_sql, page_params = cursor.execute.call_args_list[1].args

    assert "COUNT(*)" in count_sql
    assert "event_type = %s" in count_sql
    assert "outcome = %s" in count_sql
    assert count_params == [
        "authorization",
        "denied",
        start,
        end,
    ]

    assert "ORDER BY event_timestamp DESC, id DESC" in page_sql
    assert "LIMIT %s OFFSET %s" in page_sql
    assert page_params == [
        "authorization",
        "denied",
        start,
        end,
        10,
        10,
    ]

    assert result["total"] == 3
    assert result["page"] == 2
    assert result["page_size"] == 10
    assert result["items"][0]["id"] == 12
    assert result["items"][0]["event_type"] == "authorization"
