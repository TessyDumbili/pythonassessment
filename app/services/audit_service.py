"""
TESTIMONY DUMBILI - 2608552
Trinity University
COM-7033 Student Support Case Management System

Security audit service.
"""

from app.db import query_db


def record_audit(
    connection,
    actor_id,
    action,
    target_type,
    target_id=None
):
    """
    Record an audit event using an existing transaction.

    Never pass passwords, reset tokens, session
    identifiers or administrator setup secrets.
    """

    connection.execute(
        """
        INSERT INTO audit_events
        (
            actor_id,
            action,
            target_type,
            target_id
        )
        VALUES (?, ?, ?, ?)
        """,
        (
            actor_id,
            action,
            target_type,
            target_id
        )
    )


def get_audit_history(limit=100):
    """
    Retrieve recent audit events for authorised
    administrator.

    Authorization must be checked by the caller.
    """

    limit = max(1, min(int(limit), 100))

    return query_db(
        """
        SELECT
            a.id,
            a.actor_id,
            u.full_name AS actor_name,
            a.action,
            a.target_type,
            a.target_id,
            a.created_at
        FROM audit_events AS a
        LEFT JOIN users AS u
            ON u.id = a.actor_id
        ORDER BY a.id DESC
        LIMIT ?
        """,
        (limit,)
    )