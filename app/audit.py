import json
import logging
from datetime import datetime, timezone

from app.database import get_audit_connection

audit_logger = logging.getLogger("iam.audit")
persistence_logger = logging.getLogger("iam.audit.persistence")


def record_audit_event(
    event: str,
    outcome: str,
    action: str,
    role: str | None = None,
):
    timestamp = datetime.now(timezone.utc)

    record = {
        "timestamp": timestamp.isoformat(),
        "event": event,
        "outcome": outcome,
        "action": action,
    }

    if role:
        record["role"] = role

    # Preserve structured application logging.
    audit_logger.info(json.dumps(record, sort_keys=True))

    # Persist the event independently of the application logger.
    try:
        with get_audit_connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO audit_events (
                        event_timestamp,
                        event_type,
                        outcome,
                        action,
                        role
                    )
                    VALUES (%s, %s, %s, %s, %s)
                    """,
                    (timestamp, event, outcome, action, role),
                )
    except Exception:
        # Never interrupt authentication or authorization because
        # the audit database is temporarily unavailable.
        persistence_logger.warning(
            "Audit event could not be persisted to PostgreSQL."
        )
