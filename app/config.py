"""
TESTIMONY DUMBILI - 2608552
Trinity University
COM-7033 Student Support Case Management System

Application configuration.
"""

import os

from datetime import timedelta
from pathlib import Path

from dotenv import load_dotenv


# Load environment variables
BASE_DIR = Path(__file__).resolve().parent.parent

load_dotenv(BASE_DIR / ".env")


# Project directories
INSTANCE_DIR = BASE_DIR / "instance"


def get_env_bool(name, default=False):

    value = os.environ.get(name)

    if value is None:
        return default

    value = value.strip().lower()

    if value in ("true", "1", "yes", "on"):
        return True

    if value in ("false", "0", "no", "off"):
        return False

    raise ValueError(
        f"{name} must be true or false."
    )


class Config:

    # Application security
    SECRET_KEY = os.environ.get("SECRET_KEY")
    FIELD_ENCRYPTION_KEY = os.environ.get(
        "FIELD_ENCRYPTION_KEY"
    )

    # SQLite database
    DATABASE_NAME = "university_support.db"

    DATABASE_PATH = str(
        INSTANCE_DIR / DATABASE_NAME
    )

    # Session security
    SESSION_COOKIE_HTTPONLY = True

    SESSION_COOKIE_SAMESITE = "Lax"

    SESSION_COOKIE_SECURE = get_env_bool(
        "SESSION_COOKIE_SECURE",
        default=False
    )

    # Session expiration
    SESSION_IDLE_TIMEOUT = timedelta(
        minutes=20
    )

    SESSION_ABSOLUTE_TIMEOUT = timedelta(
        hours=9
    )

    PERMANENT_SESSION_LIFETIME = timedelta(
        minutes=20
    )

    SESSION_REFRESH_EACH_REQUEST = True

    # Request size limit
    MAX_CONTENT_LENGTH = 200 * 1024

    # CSRF protection
    WTF_CSRF_ENABLED = True

    WTF_CSRF_TIME_LIMIT = 3600

    WTF_CSRF_SSL_STRICT = True

    # Flask configuration
    JSON_SORT_KEYS = False

    PREFERRED_URL_SCHEME = (
        "https"
        if SESSION_COOKIE_SECURE
        else "http"
    )

    # Initial administrator setup
    INITIAL_ADMIN_SETUP_SECRET = os.environ.get(
        "INITIAL_ADMIN_SETUP_SECRET"
    )

    PUBLIC_BASE_URL = os.environ.get(
        "PUBLIC_BASE_URL",
        "http://127.0.0.1:5000"
    ).rstrip("/")

    # SMTP configuration
    SMTP_HOST = os.environ.get("SMTP_HOST")

    SMTP_PORT = int(
        os.environ.get("SMTP_PORT", "587")
    )

    SMTP_USERNAME = os.environ.get(
        "SMTP_USERNAME"
    )

    SMTP_PASSWORD = os.environ.get(
        "SMTP_PASSWORD"
    )

    SMTP_FROM_EMAIL = os.environ.get(
        "SMTP_FROM_EMAIL"
    )

    SMTP_USE_TLS = get_env_bool(
        "SMTP_USE_TLS",
        default=True
    )