"""
TESTIMONY DUMBILI - 2608552
Trinity University
COM-7033 Student Support Case Management System

Secure session management.
"""

from datetime import datetime, timezone  # Provides timezone-aware UTC time.
from typing import TypeGuard

from flask import (
    flash,  # Displays a session-expiry message to the user.
    redirect,  # Sends the user to another route.
    request,  # Provides information about the current request.
    session,  # Reads and updates the current Flask session.
    url_for  # Builds the login page URL.
)

from flask_login import (
    current_user,  # Identifies the account making the current request.
    logout_user  # Ends the Flask-Login authentication session.
)

from app.db import transaction
from app.services.audit_service import record_audit


def _is_session_timestamp(value: object) -> TypeGuard[int | float]:
    return type(value) in (int, float)


# Returns the current UTC time as a timestamp for session comparisons.
def current_timestamp():

    return datetime.now(
        timezone.utc
    ).timestamp()


# Records the login time and last activity after a successful login.
def start_authenticated_session():

    now = current_timestamp()

    # Marks this session as permanent so Flask applies the configured expiry.
    session.permanent = True

    # Stores the time of successful login for the nine-hour absolute limit.
    session["login_at"] = now

    # Stores the latest activity time for the 20-minute inactivity limit.
    session["last_activity"] = now

    user_id = int(current_user.get_id())

    with transaction(immediate=True) as connection:
        record_audit(
            connection,
            user_id,
            "session_started",
            "authentication",
            user_id
        )


# Ends the Flask-Login session and removes all session data.
def clear_authenticated_session(reason="session_ended"):

    if current_user.is_authenticated:
        user_id = int(current_user.get_id())

        with transaction(immediate=True) as connection:
            record_audit(
                connection,
                user_id,
                reason,
                "authentication",
                user_id
            )

    logout_user()

    # Removes login timestamps and any other data in the session.
    session.clear()


# Registers the session-timeout check with the Flask application.
def init_session_controls(app):

    @app.before_request
    def enforce_session_limits():

        # Static files do not need authenticated-session timeout checks.
        if request.endpoint == "static":
            return None

        # Signed-out users do not need authenticated-session timeout checks.
        if not current_user.is_authenticated:
            return None

        # Read the stored login time and latest activity time.
        login_at = session.get("login_at")
        last_activity = session.get("last_activity")

        # Clear the session if either timestamp is missing or has the wrong type.
        if (
            not _is_session_timestamp(login_at)
            or not _is_session_timestamp(last_activity)
        ):

            clear_authenticated_session(
                reason="session_invalidated"
            )

            return redirect(
                url_for("auth.login")
            )

        # Get the current time and the configured session limits.
        now = current_timestamp()

        idle_limit = app.config[
            "SESSION_IDLE_TIMEOUT"
        ].total_seconds()

        absolute_limit = app.config[
            "SESSION_ABSOLUTE_TIMEOUT"
        ].total_seconds()

        # Check whether either timestamp is in the future and therefore invalid.
        invalid_timestamps = (
            now < login_at
            or now < last_activity
        )

        # The session expires after 20 minutes without user activity.
        idle_expired = (
            now - last_activity >= idle_limit
        )

        # The session expires after nine hours, even if the user stays active.
        absolute_expired = (
            now - login_at >= absolute_limit
        )

        # Clear invalid or expired sessions and ask the user to sign in again.
        if (
            invalid_timestamps
            or idle_expired
            or absolute_expired
        ):

            clear_authenticated_session(
                reason="session_expired"
            )

            flash(
                "Your session has expired. "
                "Please sign in again.",
                "warning"
            )

            return redirect(
                url_for("auth.login")
            )

        # Refresh the inactivity timestamp after valid user activity.
        session["last_activity"] = now

        return None