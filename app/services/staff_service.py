"""
TESTIMONY DUMBILI - 2608552
Trinity University
COM-7033 Student Support Case Management System
Staff approval and administrator service.
"""

from flask import abort

from app.db import query_db, transaction

from app.services.audit_service import record_audit


# Pending staff registrations
def get_pending_staff():

    return query_db(
        """
        SELECT
            id,
            full_name,
            email,
            created_at

        FROM users

        WHERE role = 'staff'
          AND approval_status = 'pending'

        ORDER BY id
        """
    )


# Staff account listing
def get_staff_accounts():

    return query_db(
        """
        SELECT
            id,
            full_name,
            email,
            role,
            approval_status,
            is_initial_admin

        FROM users

        WHERE role IN ('staff', 'administrator')

        ORDER BY id
        """
    )


# Approved staff for assignments
def get_approved_staff():

    return query_db(
        """
        SELECT
            id,
            full_name,
            email

        FROM users

        WHERE role = 'staff'
          AND approval_status = 'approved'

        ORDER BY full_name
        """
    )


# Administrator case listing
def get_all_cases():

    return query_db(
        """
        SELECT
            c.id,
            c.category,
            c.subject,
            c.status,
            c.created_at,

            u.full_name AS student_name,

            a.staff_id,

            s.full_name AS assigned_staff

        FROM support_cases AS c

        JOIN users AS u
            ON u.id = c.student_id

        LEFT JOIN case_assignments AS a
            ON a.case_id = c.id
           AND a.ended_at IS NULL

        LEFT JOIN users AS s
            ON s.id = a.staff_id

        ORDER BY c.id DESC
        """
    )


# Approve or reject staff
def review_staff_registration(
    administrator_id,
    staff_id,
    decision
):

    if decision not in ("approved", "rejected"):
        return False

    with transaction(immediate=True) as connection:

        administrator = connection.execute(
            """
            SELECT id
            FROM users
            WHERE id = ?
              AND role = 'administrator'
              AND approval_status = 'approved'
            """,
            (administrator_id,)
        ).fetchone()

        if administrator is None:
            abort(403)

        result = connection.execute(
            """
            UPDATE users

            SET approval_status = ?,
                approved_by = ?,
                approved_at = CURRENT_TIMESTAMP

            WHERE id = ?
              AND role = 'staff'
              AND approval_status = 'pending'
            """,
            (
                decision,
                administrator_id,
                staff_id
            )
        )

        if result.rowcount != 1:
            abort(404)

        record_audit(
            connection,
            administrator_id,
            "staff_" + decision,
            "user",
            staff_id
        )

    return True


# Assign or reassign cases
def assign_case(
    administrator_id,
    case_id,
    staff_id
):

    with transaction(immediate=True) as connection:

        administrator = connection.execute(
            """
            SELECT id
            FROM users
            WHERE id = ?
              AND role = 'administrator'
              AND approval_status = 'approved'
            """,
            (administrator_id,)
        ).fetchone()

        if administrator is None:
            abort(403)

        case = connection.execute(
            """
            SELECT id
            FROM support_cases
            WHERE id = ?
            """,
            (case_id,)
        ).fetchone()

        if case is None:
            abort(404)

        staff = connection.execute(
            """
            SELECT id
            FROM users
            WHERE id = ?
              AND role = 'staff'
              AND approval_status = 'approved'
            """,
            (staff_id,)
        ).fetchone()

        if staff is None:
            abort(404)

        existing = connection.execute(
            """
            SELECT staff_id
            FROM case_assignments

            WHERE case_id = ?
              AND ended_at IS NULL
            """,
            (case_id,)
        ).fetchone()

        if existing is not None:

            if existing["staff_id"] == staff_id:
                return True

            connection.execute(
                """
                UPDATE case_assignments

                SET ended_at = CURRENT_TIMESTAMP,
                    ended_by = ?

                WHERE case_id = ?
                  AND ended_at IS NULL
                """,
                (
                    administrator_id,
                    case_id
                )
            )

        connection.execute(
            """
            INSERT INTO case_assignments
            (
                case_id,
                staff_id,
                assigned_by
            )
            VALUES (?, ?, ?)
            """,
            (
                case_id,
                staff_id,
                administrator_id
            )
        )

        record_audit(
            connection,
            administrator_id,
            "case_assigned",
            "assignment",
            case_id
        )

    return True


# Promote approved staff to administrator
def promote_staff_to_administrator(
    initial_admin_id,
    staff_id
):

    with transaction(immediate=True) as connection:

        initial_admin = connection.execute(
            """
            SELECT id
            FROM users

            WHERE id = ?
              AND role = 'administrator'
              AND approval_status = 'approved'
              AND is_initial_admin = 1
            """,
            (initial_admin_id,)
        ).fetchone()

        if initial_admin is None:
            abort(403)

        result = connection.execute(
            """
            UPDATE users

            SET role = 'administrator'

            WHERE id = ?
              AND role = 'staff'
              AND approval_status = 'approved'
              AND is_initial_admin = 0
            """,
            (staff_id,)
        )

        if result.rowcount != 1:
            abort(404)

        record_audit(
            connection,
            initial_admin_id,
            "administrator_promoted",
            "user",
            staff_id
        )

    return True