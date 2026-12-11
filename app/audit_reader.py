from datetime import datetime

from app.database import get_audit_connection


def get_audit_events(
    event_type: str | None = None,
    outcome: str | None = None,
    start_date: datetime | None = None,
    end_date: datetime | None = None,
    page: int = 1,
    page_size: int = 20,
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

    where_clause = (
        f"WHERE {' AND '.join(filters)}"
        if filters
        else ""
    )

    offset = (page - 1) * page_size

    with get_audit_connection() as conn:
        with conn.cursor() as cur:
            cur.execute(
                f"""
                SELECT COUNT(*)
                FROM audit_events
                {where_clause}
                """,
                params,
            )
            total = cur.fetchone()[0]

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
        "page": page,
        "page_size": page_size,
    }
