
from datetime import datetime

from app.database import get_audit_connection


def get_audit_events(
    event_type: str | None = None,
    outcome: str | None = None,
    start_date: datetime | None = None,
    end_date: datetime | None = None,
    page: int = 1,
    page_size: int = 20,
    snapshot_id: int | None = None,
) -> dict:
    filters = []
    params = []

    if event_type:
        filters.append("event_type = %s")
        params.append(event_type)

    if outcome:
        filters.append("outcome = %s")
        params.append(outcome)

    if start_date:
        filters.append("event_timestamp >= %s")
        params.append(start_date)

    if end_date:
        filters.append("event_timestamp <= %s")
        params.append(end_date)

    offset = (page - 1) * page_size

    with get_audit_connection() as conn:
        with conn.cursor() as cur:
            if snapshot_id is None:
                cur.execute(
                    "SELECT COALESCE(MAX(id), 0) FROM audit_events"
                )
                snapshot_id = cur.fetchone()[0]

            filters.append("id <= %s")
            params.append(snapshot_id)

            where_clause = (
                f"WHERE {' AND '.join(filters)}"
            )

            cur.execute(
                f"""
                SELECT
                    COUNT(*),
                    COUNT(*) FILTER (
                        WHERE outcome = 'success'
                    ),
                    COUNT(*) FILTER (
                        WHERE outcome IN ('denied', 'failure')
                    )
                FROM audit_events
                {where_clause}
                """,
                params,
            )

            total, success, denied_or_failure = cur.fetchone()

            cur.execute(
                f"""
                SELECT
                    id,
                    event_timestamp,
                    event_type,
                    outcome,
                    action,
                    role,
                    metadata
                FROM audit_events
                {where_clause}
                ORDER BY event_timestamp DESC, id DESC
                LIMIT %s OFFSET %s
                """,
                params + [page_size, offset],
            )

            rows = cur.fetchall()

    fields = (
        "id",
        "timestamp",
        "event_type",
        "outcome",
        "action",
        "role",
        "metadata",
    )

    return {
        "items": [
            dict(zip(fields, row))
            for row in rows
        ],
        "total": total,
        "summary": {
            "success": success,
            "denied_or_failure": denied_or_failure,
        },
        "snapshot_id": snapshot_id,
        "page": page,
        "page_size": page_size,
    }
