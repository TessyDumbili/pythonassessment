"""
TESTIMONY DUMBILI - 2608552
Trinity University
COM-7033 Student Support Case Management System
Case management service.
"""

from flask import abort

from app.db import query_db, transaction
from app.services.audit_service import record_audit
from app.services.field_encryption import decrypt_field, encrypt_field
from app.services.input_validation import has_disallowed_control_characters


# Case categories
CASE_CATEGORIES = (
    "Wellbeing",
    "Academic Support",
    "Financial Support",
    "Disability Support",
    "Accommodation Issues"
)


# Case statuses
CASE_STATUSES = (
    "New",
    "In Progress",
    "Awaiting Student",
    "Closed"
)


# Validate case information
def validate_case(category, subject, description):

    errors = {}

    if category not in CASE_CATEGORIES:
        errors["category"] = "Select a valid support category."

    if not isinstance(subject, str):
        subject = ""

    if not isinstance(description, str):
        description = ""

    if (
        not 1 <= len(subject.strip()) <= 200
        or has_disallowed_control_characters(subject)
    ):
        errors["subject"] = (
            "Subject must contain between 1 and 200 characters."
        )

    if (
        not 1 <= len(description.strip()) <= 5000
        or has_disallowed_control_characters(
            description,
            allow_whitespace_controls=True
        )
    ):
        errors["description"] = (
            "Description must contain between 1 and 5000 characters."
        )

    return errors


# Create student support case
def create_student_case(
    student_id,
    category,
    subject,
    description
):

    errors = validate_case(
        category,
        subject,
        description
    )

    if errors:
        return None, errors

    with transaction(immediate=True) as connection:

        student = connection.execute(
            """
            SELECT id
            FROM users
            WHERE id = ?
              AND role = 'student'
              AND approval_status = 'approved'
            """,
            (student_id,)
        ).fetchone()

        if student is None:
            abort(403)

        cursor = connection.execute(
            """
            INSERT INTO support_cases
            (
                student_id,
                category,
                subject,
                description,
                status
            )
            VALUES (?, ?, ?, ?, 'New')
            """,
            (
                student_id,
                category,
                subject.strip(),
                encrypt_field(description.strip())
            )
        )

        case_id = cursor.lastrowid

        record_audit(
            connection,
            student_id,
            "case_created",
            "case",
            case_id
        )

    return case_id, {}


# Student case listing
def get_student_cases(student_id):

    return query_db(
        """
        SELECT
            id,
            category,
            subject,
            status,
            created_at,
            updated_at
        FROM support_cases
        WHERE student_id = ?
        ORDER BY id DESC
        """,
        (student_id,)
    )


# Student case details
def get_student_case(student_id, case_id):

    case = query_db(
        """
        SELECT
            id,
            category,
            subject,
            description,
            status,
            created_at,
            updated_at,
            closed_at
        FROM support_cases
        WHERE id = ?
          AND student_id = ?
        """,
        (case_id, student_id),
        one=True
    )
    if case is None:
        return None

    case = dict(case)
    case["description"] = decrypt_field(case["description"])
    return case


# Student dashboard summary
def get_student_case_summary(student_id):

    return query_db(
        """
        SELECT
            COUNT(*) AS total_cases,

            SUM(CASE WHEN status = 'New'
                THEN 1 ELSE 0 END) AS new_cases,

            SUM(CASE WHEN status = 'In Progress'
                THEN 1 ELSE 0 END) AS in_progress_cases,

            SUM(CASE WHEN status = 'Awaiting Student'
                THEN 1 ELSE 0 END) AS awaiting_student_cases,

            SUM(CASE WHEN status = 'Closed'
                THEN 1 ELSE 0 END) AS closed_cases

        FROM support_cases
        WHERE student_id = ?
        """,
        (student_id,),
        one=True
    )


# Staff assigned cases
def get_assigned_cases(staff_id):

    return query_db(
        """
        SELECT
            c.id,
            c.category,
            c.subject,
            c.status,
            c.created_at,
            c.updated_at

        FROM support_cases AS c

        JOIN case_assignments AS a
            ON a.case_id = c.id

        WHERE a.staff_id = ?
          AND a.ended_at IS NULL

        ORDER BY c.id DESC
        """,
        (staff_id,)
    )


# Staff case details
def get_assigned_case(staff_id, case_id):

    case = query_db(
        """
        SELECT
            c.id,
            c.category,
            c.subject,
            c.description,
            c.status,
            c.created_at,
            c.updated_at,
            c.closed_at

        FROM support_cases AS c

        JOIN case_assignments AS a
            ON a.case_id = c.id

        WHERE c.id = ?
          AND a.staff_id = ?
          AND a.ended_at IS NULL
        """,
        (case_id, staff_id),
        one=True
    )
    if case is None:
        return None

    case = dict(case)
    case["description"] = decrypt_field(case["description"])
    return case


# Internal notes
def get_internal_notes(staff_id, case_id):

    assigned_case = get_assigned_case(
        staff_id,
        case_id
    )

    if assigned_case is None:
        abort(404)

    notes = query_db(
        """
        SELECT
            n.id,
            n.note_text,
            n.created_at,
            u.full_name AS author

        FROM internal_notes AS n

        JOIN users AS u
            ON u.id = n.author_id

        WHERE n.case_id = ?

        ORDER BY n.id DESC
        """,
        (case_id,)
    )
    decrypted_notes = []
    for note in notes:
        note = dict(note)
        note["note_text"] = decrypt_field(note["note_text"])
        decrypted_notes.append(note)
    return decrypted_notes


# Update assigned case status
def update_case_status(staff_id, case_id, new_status):

    if new_status not in CASE_STATUSES:
        return False

    with transaction(immediate=True) as connection:

        assignment = connection.execute(
            """
            SELECT a.id
            FROM case_assignments AS a

            JOIN users AS u
                ON u.id = a.staff_id

            WHERE a.case_id = ?
              AND a.staff_id = ?
              AND a.ended_at IS NULL
              AND u.role = 'staff'
              AND u.approval_status = 'approved'
            """,
            (case_id, staff_id)
        ).fetchone()

        if assignment is None:
            abort(404)

        connection.execute(
            """
            UPDATE support_cases

            SET status = ?,
                updated_at = CURRENT_TIMESTAMP,

                closed_at = CASE
                    WHEN ? = 'Closed'
                    THEN CURRENT_TIMESTAMP
                END

            WHERE id = ?
            """,
            (new_status, new_status, case_id)
        )

        record_audit(
            connection,
            staff_id,
            "case_status_updated",
            "case",
            case_id
        )

    return True


# Add internal staff note
def add_internal_note(staff_id, case_id, note_text):

    if not isinstance(note_text, str):
        return False

    if (
        not 1 <= len(note_text.strip()) <= 5000
        or has_disallowed_control_characters(
            note_text,
            allow_whitespace_controls=True
        )
    ):
        return False

    with transaction(immediate=True) as connection:

        assignment = connection.execute(
            """
            SELECT a.id
            FROM case_assignments AS a

            JOIN users AS u
                ON u.id = a.staff_id

            WHERE a.case_id = ?
              AND a.staff_id = ?
              AND a.ended_at IS NULL
              AND u.role = 'staff'
              AND u.approval_status = 'approved'
            """,
            (case_id, staff_id)
        ).fetchone()

        if assignment is None:
            abort(404)

        connection.execute(
            """
            INSERT INTO internal_notes
            (
                case_id,
                author_id,
                note_text
            )
            VALUES (?, ?, ?)
            """,
            (
                case_id,
                staff_id,
                encrypt_field(note_text.strip())
            )
        )

        record_audit(
            connection,
            staff_id,
            "internal_note_created",
            "case",
            case_id
        )

    return True


def delete_case(actor_id, case_id, student_id=None):
    with transaction(immediate=True) as connection:
        case = connection.execute(
            """
            SELECT id, student_id
            FROM support_cases
            WHERE id = ?
            """,
            (case_id,)
        ).fetchone()

        if case is None:
            return False

        # If a student is calling, ensure this is their case.
        if student_id is not None and case["student_id"] != student_id:
            return False

        # These rows use ON DELETE RESTRICT, so remove them first.
        connection.execute(
            "DELETE FROM internal_notes WHERE case_id = ?",
            (case_id,)
        )
        connection.execute(
            "DELETE FROM case_assignments WHERE case_id = ?",
            (case_id,)
        )
        connection.execute(
            "DELETE FROM support_cases WHERE id = ?",
            (case_id,)
        )

        record_audit(
            connection,
            actor_id,
            "case_deleted",
            "case",
            case_id
        )

    return True
def get_admin_cases():
    """List cases for the admin dashboard."""
    return query_db(
        """
        SELECT
            c.id,
            c.student_id,
            u.full_name AS student_name,
            c.category,
            c.subject,
            c.status,
            c.created_at,
            c.updated_at
        FROM support_cases AS c
        JOIN users AS u ON u.id = c.student_id
        ORDER BY c.updated_at DESC, c.id DESC
        """
    )


def get_admin_case_detail(case_id):
    """Fetch a case and its internal notes for an authorized admin route."""
    case = query_db(
        """
        SELECT
            c.id,
            c.student_id,
            u.full_name AS student_name,
            c.category,
            c.subject,
            c.description,
            c.status,
            c.created_at,
            c.updated_at,
            c.closed_at
        FROM support_cases AS c
        JOIN users AS u ON u.id = c.student_id
        WHERE c.id = ?
        """,
        (case_id,),
        one=True,
    )

    if case is None:
        return None

    case = dict(case)
    case["description"] = decrypt_field(case["description"])

    notes = query_db(
        """
        SELECT
            n.id,
            n.note_text,
            n.created_at,
            u.full_name AS author
        FROM internal_notes AS n
        JOIN users AS u ON u.id = n.author_id
        WHERE n.case_id = ?
        ORDER BY n.created_at DESC, n.id DESC
        """,
        (case_id,),
    )

    case["internal_notes"] = [
        {
            **dict(note),
            "note_text": decrypt_field(note["note_text"]),
        }
        for note in notes
    ]

    return case

def replace_case_staff_assignments(admin_id, case_id, staff_ids):
    """Set the active staff team for a case; caller must authorize admin."""
    try:
        requested_ids = {int(staff_id) for staff_id in staff_ids}
    except (TypeError, ValueError):
        return False, "Select valid staff accounts."

    if not requested_ids:
        return False, "Select at least one staff member."

    with transaction(immediate=True) as connection:
        admin = connection.execute(
            """
            SELECT id
            FROM users
            WHERE id = ?
              AND role = 'administrator'
              AND approval_status = 'approved'
            """,
            (admin_id,),
        ).fetchone()

        case = connection.execute(
            "SELECT id FROM support_cases WHERE id = ?",
            (case_id,),
        ).fetchone()

        if admin is None or case is None:
            return False, "The assignment could not be completed."

        placeholders = ",".join("?" for _ in requested_ids)
        valid_staff = connection.execute(
            f"""
            SELECT id
            FROM users
            WHERE role = 'staff'
              AND approval_status = 'approved'
              AND id IN ({placeholders})
            """,
            tuple(requested_ids),
        ).fetchall()

        valid_ids = {row["id"] for row in valid_staff}
        if valid_ids != requested_ids:
            return False, "Select only active, approved staff accounts."

        current_rows = connection.execute(
            """
            SELECT id, staff_id
            FROM case_assignments
            WHERE case_id = ?
              AND ended_at IS NULL
            """,
            (case_id,),
        ).fetchall()

        current_ids = {row["staff_id"] for row in current_rows}

        # End assignments removed from the selected team.
        for row in current_rows:
            if row["staff_id"] not in requested_ids:
                connection.execute(
                    """
                    UPDATE case_assignments
                    SET ended_at = CURRENT_TIMESTAMP,
                        ended_by = ?
                    WHERE id = ?
                    """,
                    (admin_id, row["id"]),
                )

        # Add only staff members who are not already assigned.
        for staff_id in requested_ids - current_ids:
            cursor = connection.execute(
                """
                INSERT INTO case_assignments
                    (case_id, staff_id, assigned_by)
                VALUES (?, ?, ?)
                """,
                (case_id, staff_id, admin_id),
            )

            record_audit(
                connection,
                admin_id,
                "case_staff_assigned",
                "assignment",
                cursor.lastrowid,
            )

        record_audit(
            connection,
            admin_id,
            "case_assignment_team_updated",
            "case",
            case_id,
        )

    return True, None