"""
TESTIMONY DUMBILI - 2608552
Trinity University
COM-7033 Student Support Case Management System
Flask application factory.
"""

from pathlib import Path

from flask import Flask

from flask_login import (
    LoginManager,
    current_user
)

from flask_wtf.csrf import CSRFProtect

from .config import Config


login_manager = LoginManager()
csrf = CSRFProtect()


def create_app():

    # Project directories
    project_root = Path(__file__).resolve().parent.parent

    template_directory = project_root / "templates"
    static_directory = project_root / "static"
    instance_directory = project_root / "instance"

    # Create instance directory
    instance_directory.mkdir(
        parents=True,
        exist_ok=True
    )

    # Create Flask application
    app = Flask(
        __name__,
        template_folder=str(template_directory),
        static_folder=str(static_directory),
        static_url_path="/static",
        instance_path=str(instance_directory),
        instance_relative_config=True
    )

    # Load configuration
    app.config.from_object(Config)

    # Validate application secret
    secret_key = app.config.get("SECRET_KEY")

    if not secret_key or len(secret_key) < 32:

        raise RuntimeError(
            "SECRET_KEY must be configured "
            "with at least 32 characters."
        )

    from cryptography.fernet import Fernet

    field_encryption_key = app.config.get(
        "FIELD_ENCRYPTION_KEY"
    )

    if not field_encryption_key:
        raise RuntimeError(
            "FIELD_ENCRYPTION_KEY must be configured "
            "with a valid Fernet key."
        )

    try:
        Fernet(field_encryption_key.encode("ascii"))
    except (ValueError, UnicodeEncodeError, TypeError) as error:
        raise RuntimeError(
            "FIELD_ENCRYPTION_KEY must be a valid Fernet key."
        ) from error

    # Validate database location
    database_path = Path(
        app.config["DATABASE_PATH"]
    ).resolve()

    expected_instance = instance_directory.resolve()

    if database_path.parent != expected_instance:

        raise RuntimeError(
            "SQLite database must be stored "
            "inside the instance directory."
        )

    # Initialize database integration
    from .db import init_app as init_database

    init_database(app)

    # Initialize Flask-Login
    login_manager.init_app(app)

    login_manager.session_protection = "strong"

    login_manager.login_view = "auth.login"

    login_manager.login_message = (
        "Please sign in to continue."
    )

    login_manager.login_message_category = "warning"

    # Initialize CSRF protection
    from .security.csrf import init_csrf

    init_csrf(app, csrf)

    # Authentication imports
    from .security.access import User

    from .security.sessions import init_session_controls

    from .services.auth_service import get_active_user

    # Flask-Login user loader
    @login_manager.user_loader
    def load_user(user_id):

        try:
            user_id = int(user_id)

        except (TypeError, ValueError):
            return None

        user_data = get_active_user(user_id)

        if user_data is None:
            return None

        return User(user_data)

    # Register main application routes
    from .routes.main import main_bp

    app.register_blueprint(main_bp)

    # Register authentication routes
    from .routes.auth import auth_bp

    app.register_blueprint(auth_bp)

    # Initialize session controls
    init_session_controls(app)

    # Student case management routes
    from .routes.students import students_bp

    app.register_blueprint(students_bp)

    # Staff case management routes
    from .routes.staff import staff_bp

    app.register_blueprint(staff_bp)

    # Administrator management routes
    from .routes.admin import admin_bp

    app.register_blueprint(admin_bp)

    # Role-based navigation
    @app.context_processor
    def inject_navigation():

        guest_links = [
            {
                "label": "Home",
                "endpoint": "main.index"
            },
            {
                "label": "Login",
                "endpoint": "auth.login"
            },
            {
                "label": "Student Registration",
                "endpoint": "auth.register_student_route"
            },
            {
                "label": "Staff Registration",
                "endpoint": "auth.register_staff_route"
            }
        ]

        student_links = [
            {
                "label": "Home",
                "endpoint": "main.index"
            },
            {
                "label": "Dashboard",
                "endpoint": "students.dashboard"
            },
            {
                "label": "My Cases",
                "endpoint": "students.cases"
            },
            {
                "label": "Submit Case",
                "endpoint": "students.submit_case"
            },
            {
                "label": "Account Settings",
                "endpoint": "students.account_settings"
            }

        ]

        staff_links = [
            {
                "label": "Home",
                "endpoint": "main.index"
            },
            {
                "label": "Dashboard",
                "endpoint": "staff.dashboard"
            },
            {
                "label": "Assigned Cases",
                "endpoint": "staff.assigned_cases"
            }
        ]

        admin_links = [
            {
                "label": "Home",
                "endpoint": "main.index"
            },
            {
                "label": "Dashboard",
                "endpoint": "admin.dashboard"
            },
            {
                "label": "Pending Staff",
                "endpoint": "admin.pending_staff"
            },
            {
                "label": "Case Assignments",
                "endpoint": "admin.assign_cases"
            },
            {
                "label": "Manage Staff",
                "endpoint": "admin.manage_staff"
            },
            {
                "label": "Deletion Requests",
                "endpoint": "admin.account_deletion_requests"
            }
        ]

        navigation = {
            "is_authenticated": current_user.is_authenticated,

            "role": (
                current_user.role
                if current_user.is_authenticated
                else None
            ),

            "guest_links": guest_links,

            "student_links": student_links,

            "staff_links": staff_links,

            "admin_links": admin_links,

            "logout_endpoint": "auth.logout"
        }

        return {
            "navigation": navigation
        }

    # Security response headers
    @app.after_request
    def set_security_headers(response):

        response.headers[
            "X-Content-Type-Options"
        ] = "nosniff"

        response.headers[
            "X-Frame-Options"
        ] = "DENY"

        response.headers[
            "Referrer-Policy"
        ] = "strict-origin-when-cross-origin"

        response.headers[
            "Content-Security-Policy"
        ] = (
            "default-src 'self'; "
            "script-src 'self'; "
            "style-src 'self'; "
            "img-src 'self' data:; "
            "font-src 'self'; "
            "connect-src 'self'; "
            "form-action 'self'; "
            "frame-ancestors 'none'; "
            "base-uri 'self'; "
            "object-src 'none'"
        )

        response.headers[
            "Permissions-Policy"
        ] = (
            "camera=(), "
            "microphone=(), "
            "geolocation=()"
        )

        # Prevent sensitive dynamic responses from being cached
        if not response.direct_passthrough:

            if not response.headers.get("Cache-Control"):

                response.headers[
                    "Cache-Control"
                ] = "no-store"

        return response

    # Request size error
    @app.errorhandler(413)
    def request_too_large(_error):

        return (
            "The submitted request is too large. "
            "Please reduce its size and try again.",
            413
        )

    # Access denied error
    @app.errorhandler(403)
    def access_denied(_error):

        return (
            "You do not have permission "
            "to access this page.",
            403
        )

    # Page not found error
    @app.errorhandler(404)
    def page_not_found(_error):

        return (
            "The requested page could not be found.",
            404
        )

    # Server error
    @app.errorhandler(500)
    def server_error(_error):

        return (
            "An unexpected error occurred. "
            "Please try again later.",
            500
        )

    return app