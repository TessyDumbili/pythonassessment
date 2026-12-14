"""
TESTIMONY DUMBILI - 2608552
Trinity University
COM-7033 Student Support Case Management System

Authentication identity and authorization.
"""

from functools import wraps  # Preserves the original view function when using a decorator.

from flask import abort, redirect, url_for  # Handles denied access and redirects.

from flask_login import (
    UserMixin,  # Provides the standard methods Flask-Login requires.
    current_user  # Gives access to the account making the current request.
)


# 1. User represents an authenticated account.
class User(UserMixin):

    def __init__(self, row):
        # Store the account ID as a string, as required by Flask-Login.
        self.id = str(row["id"])

        # Store the account details used by the application.
        self.full_name = row["full_name"]
        self.email = row["email"]
        self.role = row["role"]
        self.approval_status = row["approval_status"]

        # Record whether this is the original administrator account.
        self.is_initial_admin = bool(
            row["is_initial_admin"]
        )

    @property
    def is_active(self):
        # Only approved accounts are considered active.
        return self.approval_status == "approved"


# 2. role_required() restricts routes to permitted roles.
def role_required(*allowed_roles):

    def decorator(view):

        @wraps(view)
        def wrapped_view(*args, **kwargs):

            # Send users who are not signed in to the login page.
            if not current_user.is_authenticated:
                return redirect(
                    url_for("auth.login")
                )

            # Deny access if the account is not approved and active.
            if not current_user.is_active:
                abort(403)

            # Deny access if the account role is not permitted for this route.
            if current_user.role not in allowed_roles:
                abort(403)

            # Continue to the route when the account is authorized.
            return view(*args, **kwargs)

        return wrapped_view

    return decorator


# 3. initial_admin_required() protects initial-administrator-only functionality.
def initial_admin_required(view):

    @wraps(view)
    def wrapped_view(*args, **kwargs):

        # Send users who are not signed in to the login page.
        if not current_user.is_authenticated:
            return redirect(
                url_for("auth.login")
            )

        # Deny access if the account is not approved and active.
        if not current_user.is_active:
            abort(403)

        # Deny access if the account is not the initial administrator.
        if (
            current_user.role != "administrator"
            or not current_user.is_initial_admin
        ):
            abort(403)

        # Continue to the route only for the initial administrator.
        return view(*args, **kwargs)

    return wrapped_view