"""
    TESTIMONY DUMBILI-2608552

  Trinity University
  COM-7033 Student Support Case Management System

  Application configuration.
  """

import os
from datetime import timedelta
from pathlib import Path
from flask_login import LoginManager
from flask_wtf.csrf import CSRFProtect
from dotenv import load_dotenv
load_dotenv()


BASE_DIR = Path(__file__).resolve().parent.parent # Finds the project root folder.
INSTANCE_DIR = BASE_DIR / "instance" # Sets the private folder for app data.


def get_env_bool(name, default=False):

    #Read a boolean value from an environment variable.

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
    #Main Flask application configuration
    # secrets
    SECRET_KEY = os.environ.get("SECRET_KEY", "local-development-key")

    # SQLite Database
    DATABASE_NAME = "university_support.db"
    DATABASE_PATH = str(
        INSTANCE_DIR / DATABASE_NAME
    )

    # Session Security
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax" # limits cross-site requests using (CSRF)
    SESSION_COOKIE_SECURE = get_env_bool(
        "SESSION_COOKIE_SECURE",
        default=False
    )

    # Session Expiration
    SESSION_IDLE_TIMEOUT = timedelta(minutes=20)
    SESSION_ABSOLUTE_TIMEOUT = timedelta(hours=9) #will end an active session after a work day
    PERMANENT_SESSION_LIFETIME = timedelta(minutes=20) #the system logs out when idle
    SESSION_REFRESH_EACH_REQUEST = True

    # Request Size Limits
    MAX_CONTENT_LENGTH = 200 * 1024

    # CSRF Protection
    WTF_CSRF_ENABLED = True #submitted forms are protected using CSRF
    WTF_CSRF_TIME_LIMIT = 3600 #token is valid for one hour
    WTF_CSRF_SSL_STRICT = True

    # Flask Configuration
    JSON_SORT_KEYS = False
    PREFERRED_URL_SCHEME = (
        "https"
        if SESSION_COOKIE_SECURE
        else "http"
    )

    # Initial Administrator Setup
    INITIAL_ADMIN_SETUP_SECRET = os.environ.get(
        "INITIAL_ADMIN_SETUP_SECRET"
    )