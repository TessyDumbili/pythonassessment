"""
TESTIMONY DUMBILI - 2608552
Trinity University
COM-7033 Student Support Case Management System

Authentication routes.
"""

from flask import (
    Blueprint,  # Groups related Flask routes together.
    render_template,  # Displays an HTML template.
    request,  # Reads submitted form data and request details.
    redirect,  # Sends the user to another route.
    url_for,  # Builds a URL from a Flask endpoint name.
    flash,  # Displays a message on the next page.
    session  # Reads and updates the current session.
)

from flask_login import (
    current_user,  # Identifies the account making the current request.
    login_user,  # Signs an account in.
    login_required  # Restricts a route to signed-in users.
)

from app.security.access import User  # Represents a signed-in account.

from app.security.sessions import (
    start_authenticated_session,  # Records login and activity timestamps.
    clear_authenticated_session  # Signs the user out and clears session data.
)

from app.services.auth_service import (
    register_student,  # Validates and creates a student account.
    register_staff,  # Validates staff registration or initial admin setup.
    authenticate_user,  # Checks login details and account status.
    initial_admin_setup_available  # Checks whether initial admin setup is available.
)
from app.services.password_service import (
    request_password_reset,
    reset_link_valid,
    complete_password_reset
)


# Creates a blueprint to group the authentication routes.
auth_bp = Blueprint(
    "auth",
    __name__
)



# STUDENT REGISTRATION


# Displays and processes the student registration form.
@auth_bp.route(
    "/register/student",
    methods=["GET", "POST"]
)
def register_student_route():

    # Sends signed-in users to the authenticated dashboard.
    if current_user.is_authenticated:
        return redirect(
            url_for("auth.dashboard")
        )

    # Stores validation messages returned by the service.
    errors = {}

    # Stores form values that can be shown again if validation fails.
    form_data = {}

    # Processes the form only when it is submitted.
    if request.method == "POST":

        # Reads the student's name and email from the form.
        form_data = {
            "full_name": request.form.get("full_name", ""),
            "email": request.form.get("email", "")
        }

        # Asks the service to validate and create the student account.
        success, errors = register_student(
            form_data["full_name"],
            form_data["email"],
            request.form.get("password", ""),
            request.form.get("confirm_password", "")
        )

        # Sends the student to sign in after successful registration.
        if success:

            flash(
                "Student registration completed. "
                "Please sign in.",
                "success"
            )

            return redirect(
                url_for("auth.login")
            )

    # Displays the registration form and any validation messages.
    return render_template(
        "auth/register.html",
        registration_type="student",
        errors=errors,
        form_data=form_data,
        initial_admin_setup_available=False
    )



# STAFF REGISTRATION


# Displays and processes staff registration or initial admin setup.
@auth_bp.route(
    "/register/staff",
    methods=["GET", "POST"]
)
def register_staff_route():

    # Sends signed-in users to the authenticated dashboard.
    if current_user.is_authenticated:
        return redirect(
            url_for("auth.dashboard")
        )

    # Stores validation messages returned by the service.
    errors = {}

    # Stores form values that can be shown again if validation fails.
    form_data = {}

    # Checks whether the one-time initial admin setup is available.
    setup_available = initial_admin_setup_available()

    # Processes the form only when it is submitted.
    if request.method == "POST":

        # Reads the staff member's name and email from the form.
        form_data = {
            "full_name": request.form.get("full_name", ""),
            "email": request.form.get("email", "")
        }

        # Checks whether the form requests initial admin setup.
        setup_requested = (
            request.form.get("initial_admin_setup") == "1"
        )

        # Rejects setup requests if initial admin setup is unavailable.
        if setup_requested and not setup_available:

            errors = {
                "general": "Initial administrator setup is unavailable."
            }

        else:

            # Asks the service to create pending staff or the initial administrator.
            success, errors = register_staff(
                form_data["full_name"],
                form_data["email"],
                request.form.get("password", ""),
                request.form.get("confirm_password", ""),
                setup_requested=setup_requested,
                setup_secret=request.form.get(
                    "setup_secret",
                    ""
                )
            )

            # Confirms successful registration and sends the user to sign in.
            if success:
                if setup_requested:
                    flash(
                        "Initial administrator account created. "
                        "Please sign in.",
                        "success"
                    )
                else:
                    flash(
                        "Registration completed. "
                        "Staff accounts require administrator approval "
                        "before access is granted.",
                        "success"
                    )

                return redirect(
                    url_for("auth.login")
                )

    # Displays the form, setup availability, and any validation messages.
    return render_template(
        "auth/register.html",
        registration_type="staff",
        errors=errors,
        form_data=form_data,
        initial_admin_setup_available=setup_available
    )



# LOGIN


# Displays and processes the login form.
@auth_bp.route(
    "/login",
    methods=["GET", "POST"]
)
def login():

    # Sends signed-in users to the authenticated dashboard.
    if current_user.is_authenticated:
        return redirect(
            url_for("auth.dashboard")
        )

    # Stores validation messages returned by the service.
    errors = {}

    # Stores safe form values that can be shown again if login fails.
    form_data = {}

    # Processes the form only when it is submitted.
    if request.method == "POST":

        # Reads and trims the email address from the form.
        email = request.form.get(
            "email",
            ""
        ).strip()

        # Reads the password without altering its contents.
        password = request.form.get(
            "password",
            ""
        )

        # Keeps the email available to refill the form after a failed login.
        form_data["email"] = email

        # Asks the service to check the credentials and account status.
        user_data, error = authenticate_user(
            email,
            password
        )

        # Continues only if the service returns an active account.
        if user_data:

            # Clears existing session data before starting a new login session.
            session.clear()

            # Creates the Flask-Login user object from the account data.
            authenticated_user = User(user_data)

            # Signs the user in without creating a remember-me cookie.
            success = login_user(
                authenticated_user,
                remember=False,
                fresh=True
            )

            # Starts the session timers after a successful login.
            if success:

                start_authenticated_session()

                # Confirms successful sign-in to the user.
                flash(
                    "You have signed in successfully.",
                    "success"
                )

                # Sends the signed-in user to the dashboard.
                return redirect(
                    url_for("auth.dashboard")
                )

        # Uses a generic message to avoid revealing account status.
        errors["general"] = (
            "Invalid log in details or account does not exist."
        )

    # Displays the login form and any sign-in error.
    return render_template(
        "auth/login.html",
        errors=errors,
        form_data=form_data
    )



# AUTHENTICATED DASHBOARD


# Displays the dashboard only to signed-in users.
@auth_bp.route(
    "/dashboard",
    methods=["GET"]
)
@login_required
def dashboard():
    if current_user.role == "student":
        return redirect(url_for("students.dashboard"))
    if current_user.role == "staff":
        return redirect(url_for("staff.dashboard"))
    if current_user.role == "administrator":
        return redirect(url_for("admin.dashboard"))
    return redirect(url_for("auth.login"))



# PASSWORD RECOVERY


@auth_bp.route(
    "/forgot-password",
    methods=["GET", "POST"]
)
def forgot_password():

    if current_user.is_authenticated:
        return redirect(url_for("auth.dashboard"))

    submitted = False

    if request.method == "POST":
        request_password_reset(
            request.form.get("email", "")
        )
        submitted = True

    return render_template(
        "auth/forgot_password.html",
        submitted=submitted
    )


@auth_bp.route(
    "/reset-password/<token>",
    methods=["GET", "POST"]
)
def reset_password(token):

    if current_user.is_authenticated:
        return redirect(url_for("auth.dashboard"))

    error = None
    valid = reset_link_valid(token)

    if request.method == "POST" and valid:
        if complete_password_reset(
            token,
            request.form.get("password", ""),
            request.form.get("confirm_password", "")
        ):
            flash(
                "Your password has been reset. "
                "Please sign in.",
                "success"
            )
            return redirect(url_for("auth.login"))

        error = "Enter matching passwords containing 12 to 128 characters."

    return render_template(
        "auth/reset_password.html",
        reset_link_valid=valid,
        error=error
    )



# SECURE LOGOUT


# Accepts logout only through POST from signed-in users.
@auth_bp.route(
    "/logout",
    methods=["POST"]
)
@login_required
def logout():

    # Ends the login session and removes its stored data.
    clear_authenticated_session()

    # Confirms logout and sends the user to the login page.
    flash(
        "You have been signed out.",
        "success"
    )

    return redirect(
        url_for("auth.login")
    )