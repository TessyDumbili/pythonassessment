"""Trinity University password reset service using SQLite."""
import hashlib
import secrets
from urllib.parse import quote
from datetime import datetime, timedelta, timezone
from flask import current_app
from werkzeug.security import generate_password_hash
from app.db import query_db, transaction
from app.services.audit_service import record_audit
from app.services.auth_service import normalize_email, validate_email, validate_password
from app.services.email_service import send_reset_email

RESET_LIFETIME_MINUTES = 30


def _token_hash(token):
    return hashlib.sha256(token.encode('utf-8')).hexdigest()


def request_password_reset(email):
    """Return the same result for registered and unregistered addresses."""
    email = normalize_email(email)
    if not validate_email(email):
        return
    user = query_db('SELECT id, email FROM users WHERE email = ?', (email,), one=True)
    if user is None:
        return
    token = secrets.token_urlsafe(32)
    expires_at = (datetime.now(timezone.utc) + timedelta(minutes=RESET_LIFETIME_MINUTES)).strftime('%Y-%m-%d %H:%M:%S')
    with transaction(immediate=True) as db:
        db.execute('''INSERT INTO password_reset_tokens (user_id, token_hash, expires_at)
                      VALUES (?, ?, ?)''', (user['id'], _token_hash(token), expires_at))
        record_audit(db, user['id'], 'password_reset_requested', 'password_reset', user['id'])
    # Build the URL from a configured public origin, not from untrusted Host headers.
    origin = current_app.config.get('PUBLIC_BASE_URL', '').rstrip('/')
    if not origin:
        current_app.logger.error('PUBLIC_BASE_URL is not configured')
        return
    path = '/reset-password/' + quote(token, safe='')
    send_reset_email(user['email'], origin + path)


def reset_link_valid(token):
    if not isinstance(token, str) or not 1 <= len(token) <= 256:
        return False
    row = query_db('''SELECT id FROM password_reset_tokens
                      WHERE token_hash = ? AND used_at IS NULL
                        AND expires_at > CURRENT_TIMESTAMP''', (_token_hash(token),), one=True)
    return row is not None


def complete_password_reset(token, password, confirmation):
    if not reset_link_valid(token) or not validate_password(password) or password != confirmation:
        return False
    password_hash = generate_password_hash(password, method='scrypt')
    with transaction(immediate=True) as db:
        row = db.execute('''SELECT id, user_id FROM password_reset_tokens
                            WHERE token_hash = ? AND used_at IS NULL
                              AND expires_at > CURRENT_TIMESTAMP''', (_token_hash(token),)).fetchone()
        if row is None:
            return False
        db.execute('UPDATE users SET password_hash = ? WHERE id = ?', (password_hash, row['user_id']))
        db.execute('''UPDATE password_reset_tokens SET used_at = CURRENT_TIMESTAMP
                      WHERE user_id = ? AND used_at IS NULL''', (row['user_id'],))
        db.execute('''DELETE FROM login_attempts WHERE email =
                      (SELECT email FROM users WHERE id = ?)''', (row['user_id'],))
        record_audit(db, row['user_id'], 'password_reset_completed', 'password_reset', row['user_id'])
    return True
