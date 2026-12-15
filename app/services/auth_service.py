"""
TESTIMONY DUMBILI - 2608552
Trinity University
COM-7033 Student Support Case Management System

Authentication and account registration service.
"""

import hmac
import re
import sqlite3

from datetime import datetime, timedelta, timezone

from flask import current_app

from werkzeug.security import (
    generate_password_hash,
    check_password_hash
)

from app.db import (
    get_db,
    query_db,
    transaction
)

from app.services.audit_service import record_audit
from app.services.input_validation import (
    has_disallowed_control_characters,
    normalize_full_name
)


GENERIC_LOGIN_ERROR = (
    "Invalid login details or account does not exist."
)

GENERIC_REGISTRATION_ERROR = (
    "Registration could not be completed."
)

MAX_LOGIN_ATTEMPTS = 5

LOCKOUT_MINUTES = 15

MIN_PASSWORD_LENGTH = 12

MAX_PASSWORD_LENGTH = 128


DUMMY_PASSWORD_HASH = generate_password_hash(
    "dummy-password-for-verification",
    method="scrypt"
)


# TIME

def utc_now():

    return datetime.now(timezone.utc)


def database_time(value):

    return value.strftime(
        "%Y-%m-%d %H:%M:%S"
    )


def parse_database_time(value):

    if not value:
        return None

    return datetime.strptime(
        value,
        "%Y-%m-%d %H:%M:%S"
    ).replace(
        tzinfo=timezone.utc
    )


# INPUT VALIDATION

def normalize_email(email):

    if not isinstance(email, str):
        return ""

    return email.strip().lower()


def validate_email(email):

    if not isinstance(email, str):
        return False

    if not 3 <= len(email) <= 254:
        return False

    return re.fullmatch(
        r"[^@\s]+@[^@\s]+\.[^@\s]+",
        email
    ) is not None


def validate_password(password):

    return (
        isinstance(password, str)
        and MIN_PASSWORD_LENGTH
        <= len(password)
        <= MAX_PASSWORD_LENGTH
    )


def validate_registration(
    full_name,
    email,
    password,
    confirm_password
):

    errors = {}

    if not isinstance(full_name, str):
        full_name = ""

    full_name = normalize_full_name(full_name)

    email = normalize_email(email)

    if (
        not 1 <= len(full_name) <= 150
        or has_disallowed_control_characters(full_name)
    ):

        errors["full_name"] = (
            "Enter a valid full name."
        )

    if not validate_email(email):

        errors["email"] = (
            "Enter a valid email address."
        )

    if not validate_password(password):

        errors["password"] = (
            "Password must contain between "
            "12 and 128 characters."
        )

    if password != confirm_password:

        errors["confirm_password"] = (
            "Passwords do not match."
        )

    return errors


# ==========================================
# PASSWORD HASHING
# ==========================================

def hash_password(password):

    if not validate_password(password):

        raise ValueError(
            "Password does not meet the requirements."
        )

    return generate_password_hash(
        password,
        method="scrypt"
    )


def verify_password(password_hash, password):

    if not isinstance(password, str):
        return False

    return check_password_hash(
        password_hash,
        password
    )


# ==========================================
# ADMINISTRATOR EXISTENCE
# ==========================================

def administrator_exists(connection=None):

    if connection is None:
        connection = get_db()

    administrator = connection.execute(
        """
        SELECT id
        FROM users
        WHERE role = 'administrator'
        LIMIT 1
        """
    ).fetchone()

    return administrator is not None


def initial_admin_setup_available():

    secret = current_app.config.get(
        "INITIAL_ADMIN_SETUP_SECRET"
    )

    if not secret or len(secret) < 32:
        return False

    connection = get_db()

    if administrator_exists(connection):
        return False

    bootstrap = connection.execute(
        """
        SELECT id
        FROM administrator_bootstrap
        WHERE id = 1
        """
    ).fetchone()

    return bootstrap is None


# ==========================================
# STUDENT REGISTRATION
# ==========================================

def register_student(
    full_name,
    email,
    password,
    confirm_password
):

    errors = validate_registration(
        full_name,
        email,
        password,
        confirm_password
    )

    if errors:
        return False, errors

    full_name = normalize_full_name(full_name)

    email = normalize_email(email)

    password_hash = hash_password(password)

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
                VALUES
                (
                    ?,
                    ?,
                    ?,
                    'student',
                    'approved',
                    0
                )
                """,
                (
                    full_name,
                    email,
                    password_hash
                )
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
            "general": GENERIC_REGISTRATION_ERROR
        }


# ==========================================
# STAFF REGISTRATION
# ==========================================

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

    full_name = normalize_full_name(full_name)

    email = normalize_email(email)

    password_hash = hash_password(password)

    try:

        with transaction(immediate=True) as connection:

            if setup_requested:

                configured_secret = (
                    current_app.config.get(
                        "INITIAL_ADMIN_SETUP_SECRET"
                    ) or ""
                )

                bootstrap_exists = connection.execute(
                    """
                    SELECT id
                    FROM administrator_bootstrap
                    WHERE id = 1
                    """
                ).fetchone() is not None

                setup_valid = (
                    not administrator_exists(connection)
                    and not bootstrap_exists
                    and len(configured_secret) >= 32
                    and isinstance(setup_secret, str)
                    and hmac.compare_digest(
                        configured_secret,
                        setup_secret
                    )
                )

                if not setup_valid:

                    return False, {
                        "general": (
                            "Initial administrator setup "
                            "could not be completed."
                        )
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
                    VALUES
                    (
                        ?,
                        ?,
                        ?,
                        'administrator',
                        'approved',
                        1
                    )
                    """,
                    (
                        full_name,
                        email,
                        password_hash
                    )
                )

                user_id = cursor.lastrowid

                connection.execute(
                    """
                    INSERT INTO administrator_bootstrap
                    (
                        id,
                        initial_admin_id
                    )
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
                    VALUES
                    (
                        ?,
                        ?,
                        ?,
                        'staff',
                        'pending',
                        0
                    )
                    """,
                    (
                        full_name,
                        email,
                        password_hash
                    )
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
            "general": GENERIC_REGISTRATION_ERROR
        }



# ACTIVE USER RETRIEVAL

def get_active_user(user_id):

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
        WHERE users.id = ?
          AND users.approval_status = 'approved'
          AND NOT EXISTS (
            SELECT 1
            FROM account_deletion_requests AS r
            WHERE r.user_id = users.id
              AND r.status = 'approved'
  )
        """,
        (user_id,),
        one=True
    )



# LOGIN AUTHENTICATION

def authenticate_user(email, password):

    email = normalize_email(email)

    if not isinstance(password, str):
        password = ""

    if not validate_email(email):

        verify_password(
            DUMMY_PASSWORD_HASH,
            password
        )

        return None, GENERIC_LOGIN_ERROR

    now = utc_now()

    with transaction(immediate=True) as connection:

        attempt = connection.execute(
            """
            SELECT
                failed_attempts,
                locked_until
            FROM login_attempts
            WHERE email = ?
            """,
            (email,)
        ).fetchone()

        if attempt and attempt["locked_until"]:

            locked_until = parse_database_time(
                attempt["locked_until"]
            )

            if locked_until and now < locked_until:

                verify_password(
                    DUMMY_PASSWORD_HASH,
                    password
                )

                return None, GENERIC_LOGIN_ERROR

        user = connection.execute(
            """
            SELECT
                id,
                full_name,
                email,
                password_hash,
                role,
                approval_status,
                is_initial_admin
            FROM users
            WHERE email = ?
              AND NOT EXISTS (
                SELECT 1
                FROM account_deletion_requests AS r
                WHERE r.user_id = users.id
                  AND r.status = 'approved'
  )
            """,
            (email,)
        ).fetchone()

        stored_hash = (
            user["password_hash"]
            if user is not None
            else DUMMY_PASSWORD_HASH
        )

        password_valid = verify_password(
            stored_hash,
            password
        )

        account_active = (
            user is not None
            and user["approval_status"] == "approved"
        )

        if (
            user is not None
            and password_valid
            and account_active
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

        if attempt is None:

            failed_attempts = 1

        elif attempt["locked_until"]:

            failed_attempts = 1

        else:

            failed_attempts = (
                attempt["failed_attempts"] + 1
            )

        locked_until = None

        if failed_attempts >= MAX_LOGIN_ATTEMPTS:

            locked_until = database_time(
                now + timedelta(
                    minutes=LOCKOUT_MINUTES
                )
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

                failed_attempts =
                    excluded.failed_attempts,

                last_failed_at =
                    excluded.last_failed_at,

                locked_until =
                    excluded.locked_until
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