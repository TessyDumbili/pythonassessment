#account and registration

import hmac
import re
import sqlite3

from datetime import datetime, timedelta, timezone

from flask import current_app

from werkzeug.security import (
    generate_password_hash,
    check_password_hash
)

from app.db import get_db, query_db, transaction


GENERIC_LOGIN_ERROR = "Invalid credentials or account unavailable."


def utc_now():
    return datetime.now(timezone.utc)


def database_time(value):
    return value.strftime("%Y-%m-%d %H:%M:%S")


def validate_registration(full_name, email, password, confirm_password):
    errors = {}

    full_name = full_name.strip()
    email = email.strip().lower()

    if not 1 <= len(full_name) <= 150:
        errors["full_name"] = "Enter a valid full name."

    if (
        not 3 <= len(email) <= 254
        or not re.fullmatch(
            r"[^@\s]+@[^@\s]+\.[^@\s]+",
            email
        )
    ):
        errors["email"] = "Enter a valid email address."

    if (
        len(password) < 12
        or len(password) > 128
    ):
        errors["password"] = (
            "Password must contain between "
            "12 and 128 characters."
        )

    if password != confirm_password:
        errors["confirm_password"] = (
            "Passwords do not match."
        )

    return errors


def record_audit(connection, actor_id, action, target_type, target_id=None):
    connection.execute(
        """
        INSERT INTO audit_events
        (actor_id, action, target_type, target_id)
        VALUES (?, ?, ?, ?)
        """,
        (actor_id, action, target_type, target_id)
    )


def administrator_exists(connection=None):
    if connection is None:
        connection = get_db()

    row = connection.execute(
        """
        SELECT id
        FROM users
        WHERE role = 'administrator'
        LIMIT 1
        """
    ).fetchone()

    return row is not None


def register_student(full_name, email, password, confirm_password):
    errors = validate_registration(
        full_name,
        email,
        password,
        confirm_password
    )

    if errors:
        return False, errors

    email = email.strip().lower()
    full_name = full_name.strip()

    password_hash = generate_password_hash(
        password,
        method="scrypt"
    )

    try:
        with transaction(immediate=True) as connection:

            cursor = connection.execute(
                """
                INSERT INTO users
                (
                    full_name,
                    email,
                    password_hash,
                    role,
                    approval_status,
                    is_initial_admin
                )
                VALUES (?, ?, ?, 'student', 'approved', 0)
                """,
                (full_name, email, password_hash)
            )

            user_id = cursor.lastrowid

            record_audit(
                connection,
                user_id,
                "student_registered",
                "user",
                user_id
            )

        return True, {}

    except sqlite3.IntegrityError:
        return False, {
            "general": "Registration could not be completed."
        }


def register_staff(
    full_name,
    email,
    password,
    confirm_password,
    setup_requested=False,
    setup_secret=""
):
    errors = validate_registration(
        full_name,
        email,
        password,
        confirm_password
    )

    if errors:
        return False, errors

    email = email.strip().lower()
    full_name = full_name.strip()

    password_hash = generate_password_hash(
        password,
        method="scrypt"
    )

    try:
        with transaction(immediate=True) as connection:

            if setup_requested:

                if administrator_exists(connection):
                    return False, {
                        "general": "Initial setup is unavailable."
                    }

                configured_secret = current_app.config.get(
                    "INITIAL_ADMIN_SETUP_SECRET"
                )

                if (
                    not configured_secret
                    or len(configured_secret) < 32
                    or not hmac.compare_digest(
                        configured_secret,
                        setup_secret
                    )
                ):
                    return False, {
                        "general": "Initial setup could not be completed."
                    }

                cursor = connection.execute(
                    """
                    INSERT INTO users
                    (
                        full_name,
                        email,
                        password_hash,
                        role,
                        approval_status,
                        is_initial_admin
                    )
                    VALUES (?, ?, ?, 'administrator', 'approved', 1)
                    """,
                    (full_name, email, password_hash)
                )

                user_id = cursor.lastrowid

                connection.execute(
                    """
                    INSERT INTO administrator_bootstrap
                    (id, initial_admin_id)
                    VALUES (1, ?)
                    """,
                    (user_id,)
                )

                record_audit(
                    connection,
                    user_id,
                    "initial_administrator_created",
                    "user",
                    user_id
                )

            else:

                cursor = connection.execute(
                    """
                    INSERT INTO users
                    (
                        full_name,
                        email,
                        password_hash,
                        role,
                        approval_status,
                        is_initial_admin
                    )
                    VALUES (?, ?, ?, 'staff', 'pending', 0)
                    """,
                    (full_name, email, password_hash)
                )

                user_id = cursor.lastrowid

                record_audit(
                    connection,
                    user_id,
                    "staff_registration_requested",
                    "user",
                    user_id
                )

        return True, {}

    except sqlite3.IntegrityError:
        return False, {
            "general": "Registration could not be completed."
        }


def get_active_user(user_id):
    return query_db(
        """
        SELECT id, full_name, email, role,
               approval_status, is_initial_admin
        FROM users
        WHERE id = ?
          AND approval_status = 'approved'
        """,
        (user_id,),
        one=True
    )


def authenticate_user(email, password):
    email = email.strip().lower()
    now = utc_now()

    if not email or len(email) > 254:
        return None, GENERIC_LOGIN_ERROR

    with transaction(immediate=True) as connection:

        attempt = connection.execute(
            """
            SELECT failed_attempts, locked_until
            FROM login_attempts
            WHERE email = ?
            """,
            (email,)
        ).fetchone()

        if attempt and attempt["locked_until"]:

            locked_until = datetime.strptime(
                attempt["locked_until"],
                "%Y-%m-%d %H:%M:%S"
            ).replace(tzinfo=timezone.utc)

            if now < locked_until:
                return None, GENERIC_LOGIN_ERROR

        user = connection.execute(
            """
            SELECT *
            FROM users
            WHERE email = ?
            """,
            (email,)
        ).fetchone()

        valid_password = False

        if user:
            valid_password = check_password_hash(
                user["password_hash"],
                password
            )

        if (
            user
            and valid_password
            and user["approval_status"] == "approved"
        ):

            connection.execute(
                """
                DELETE FROM login_attempts
                WHERE email = ?
                """,
                (email,)
            )

            record_audit(
                connection,
                user["id"],
                "login_success",
                "authentication",
                user["id"]
            )

            return dict(user), None

        failed_attempts = 1

        if attempt:
            failed_attempts = attempt["failed_attempts"] + 1

            if attempt["locked_until"]:
                failed_attempts = 1

        locked_until = None

        if failed_attempts >= 5:
            locked_until = database_time(
                now + timedelta(minutes=15)
            )

        connection.execute(
            """
            INSERT INTO login_attempts
            (
                email,
                failed_attempts,
                last_failed_at,
                locked_until
            )
            VALUES (?, ?, ?, ?)
            ON CONFLICT(email)
            DO UPDATE SET
                failed_attempts = excluded.failed_attempts,
                last_failed_at = excluded.last_failed_at,
                locked_until = excluded.locked_until
            """,
            (
                email,
                failed_attempts,
                database_time(now),
                locked_until
            )
        )

        record_audit(
            connection,
            user["id"] if user else None,
            "login_failed",
            "authentication",
            user["id"] if user else None
        )

    return None, GENERIC_LOGIN_ERROR