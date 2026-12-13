"""

TESTIMONY DUMBILI - 2608552
Trinity University
COM-7033 Student Support Case Management System

Flask app creation.
"""

from pathlib import Path

from flask import Flask
from flask_login import LoginManager
from flask_wtf.csrf import CSRFProtect
from flask_wtf.csrf import CSRFError

from .config import Config


login_manager = LoginManager()
csrf = CSRFProtect()


def create_app():

    # Project directories
    project_root = Path(__file__).resolve().parent.parent

    template_directory = project_root / "templates"
    static_directory = project_root / "static"
    instance_directory = project_root / "instance"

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
        instance_path=str(instance_directory)
    )

    app.config.from_object(Config)
    from .db import init_app as init_database

    init_database(app)

    #application secret validation
    if not app.config.get("SECRET_KEY"):
        raise RuntimeError(
            "SECRET_KEY must be configured "
            "as an environment variable."
        )

    #SQLite database
    database_path = Path(
        app.config["DATABASE_PATH"]
    ).resolve()

    if database_path.parent != instance_directory.resolve():
        raise RuntimeError(
            "The SQLite database must be stored "
            "inside the instance directory."
        )

    # Initialize Flask-Login
    login_manager.init_app(app)

    login_manager.session_protection = "strong"

    # Initialize CSRF protection
    csrf.init_app(app)

    # Security response headers
    @app.after_request
    def set_security_headers(response):

        response.headers["X-Content-Type-Options"] = "nosniff"

        response.headers["X-Frame-Options"] = "DENY"

        response.headers["Referrer-Policy"] = (
            "strict-origin-when-cross-origin"
        )

        response.headers["Content-Security-Policy"] = (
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

        response.headers["Permissions-Policy"] = (
            "camera=(), "
            "microphone=(), "
            "geolocation=()"
        )

        if not response.direct_passthrough:
            response.headers["Cache-Control"] = "no-store"

        return response

    # Request size error
    @app.errorhandler(413)
    def request_too_large(error):

        return (
            "The submitted request is too large. "
            "Please reduce its size and try again.",
            413
        )

    # CSRF error
    @app.errorhandler(CSRFError)
    def handle_csrf_error(error):

        return (
            "Your request could not be verified. "
            "Please refresh the page and try again.",
            400
        )

    return app