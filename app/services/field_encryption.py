"""Encryption helpers and migration for sensitive database fields."""

import click

from cryptography.fernet import Fernet, InvalidToken
from flask import current_app

from app.db import get_db, transaction


ENCRYPTED_PREFIX = "fernet:v1:"


def _cipher():
    key = current_app.config.get("FIELD_ENCRYPTION_KEY")
    if not key:
        raise RuntimeError(
            "FIELD_ENCRYPTION_KEY is required to access "
            "encrypted case data."
        )

    try:
        return Fernet(key.encode("ascii"))
    except (ValueError, UnicodeEncodeError, TypeError) as error:
        raise RuntimeError(
            "FIELD_ENCRYPTION_KEY must be a valid Fernet key."
        ) from error


def encrypt_field(value):
    if not isinstance(value, str):
        raise TypeError("Encrypted field values must be text.")

    ciphertext = _cipher().encrypt(value.encode("utf-8")).decode("ascii")
    return ENCRYPTED_PREFIX + ciphertext


def decrypt_field(value):
    if not isinstance(value, str) or not value.startswith(ENCRYPTED_PREFIX):
        raise RuntimeError(
            "Unencrypted sensitive data was found. Run "
            "'flask --app run.py encrypt-sensitive-data' "
            "before serving the application."
        )

    token = value[len(ENCRYPTED_PREFIX):].encode("ascii")
    try:
        return _cipher().decrypt(token).decode("utf-8")
    except (InvalidToken, UnicodeDecodeError) as error:
        current_app.logger.exception(
            "Could not decrypt a sensitive database field"
        )
        raise RuntimeError(
            "Sensitive database data could not be decrypted. "
            "Check that FIELD_ENCRYPTION_KEY is unchanged."
        ) from error


def migrate_sensitive_fields():
    """Upgrade text column limits and encrypt legacy plaintext atomically."""
    encrypted_count = 0
    connection = get_db()

    definitions = connection.execute(
        """
        SELECT name, sql
        FROM sqlite_master
        WHERE type = 'table'
          AND name IN ('support_cases', 'internal_notes')
        """
    ).fetchall()
    definitions = {
        row["name"]: row["sql"]
        for row in definitions
    }

    if set(definitions) != {"support_cases", "internal_notes"}:
        raise RuntimeError(
            "Initialize the database with 'flask --app run.py init-db' "
            "before migrating sensitive data."
        )

    needs_rebuild = any(
        "between 1 and 5000" in definition.lower()
        for definition in definitions.values()
    )

    if needs_rebuild:
        if connection.in_transaction:
            raise RuntimeError(
                "Sensitive data migration cannot run during "
                "an active transaction."
            )
        connection.execute("PRAGMA foreign_keys = OFF")

    try:
        with transaction(immediate=True) as connection:
            if needs_rebuild:
                connection.execute(
                    """
                    CREATE TABLE support_cases_new (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        student_id INTEGER NOT NULL,
                        category TEXT NOT NULL
                            CHECK (length(trim(category)) BETWEEN 1 AND 100),
                        subject TEXT NOT NULL
                            CHECK (length(trim(subject)) BETWEEN 1 AND 200),
                        description TEXT NOT NULL
                            CHECK (length(trim(description)) BETWEEN 1 AND 30000),
                        status TEXT NOT NULL DEFAULT 'New'
                            CHECK (status IN (
                                'New',
                                'In Progress',
                                'Awaiting Student',
                                'Closed'
                            )),
                        created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                        updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                        closed_at TEXT,
                        FOREIGN KEY (student_id)
                            REFERENCES users(id) ON DELETE RESTRICT,
                        CHECK (
                            (status = 'Closed' AND closed_at IS NOT NULL)
                            OR
                            (status != 'Closed' AND closed_at IS NULL)
                        )
                    )
                    """
                )
                # noinspection SqlResolve
                connection.execute(
                    """
                    INSERT INTO support_cases_new
                    (id, student_id, category, subject, description, status,
                     created_at, updated_at, closed_at)
                    SELECT id, student_id, category, subject, description,
                           status, created_at, updated_at, closed_at
                    FROM support_cases
                    """
                )
                connection.execute("DROP TABLE support_cases")
                # noinspection SqlResolve
                connection.execute(
                    "ALTER TABLE support_cases_new RENAME TO support_cases"
                )
                connection.execute(
                    "CREATE INDEX IF NOT EXISTS idx_cases_student "
                    "ON support_cases(student_id)"
                )
                connection.execute(
                    "CREATE INDEX IF NOT EXISTS idx_cases_status "
                    "ON support_cases(status)"
                )

                connection.execute(
                    """
                    CREATE TABLE internal_notes_new (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        case_id INTEGER NOT NULL,
                        author_id INTEGER NOT NULL,
                        note_text TEXT NOT NULL
                            CHECK (length(trim(note_text)) BETWEEN 1 AND 30000),
                        created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                        FOREIGN KEY (case_id)
                            REFERENCES support_cases(id) ON DELETE RESTRICT,
                        FOREIGN KEY (author_id)
                            REFERENCES users(id) ON DELETE RESTRICT
                    )
                    """
                )
                # noinspection SqlResolve
                connection.execute(
                    """
                    INSERT INTO internal_notes_new
                    (id, case_id, author_id, note_text, created_at)
                    SELECT id, case_id, author_id, note_text, created_at
                    FROM internal_notes
                    """
                )
                connection.execute("DROP TABLE internal_notes")
                # noinspection SqlResolve
                connection.execute(
                    "ALTER TABLE internal_notes_new RENAME TO internal_notes"
                )
                connection.execute(
                    "CREATE INDEX IF NOT EXISTS idx_notes_case "
                    "ON internal_notes(case_id)"
                )

            cases = connection.execute(
                "SELECT id, description FROM support_cases"
            ).fetchall()
            for case in cases:
                if not case["description"].startswith(ENCRYPTED_PREFIX):
                    connection.execute(
                        "UPDATE support_cases SET description = ? WHERE id = ?",
                        (encrypt_field(case["description"]), case["id"])
                    )
                    encrypted_count += 1

            notes = connection.execute(
                "SELECT id, note_text FROM internal_notes"
            ).fetchall()
            for note in notes:
                if not note["note_text"].startswith(ENCRYPTED_PREFIX):
                    connection.execute(
                        "UPDATE internal_notes SET note_text = ? WHERE id = ?",
                        (encrypt_field(note["note_text"]), note["id"])
                    )
                    encrypted_count += 1

            if needs_rebuild:
                foreign_key_errors = connection.execute(
                    "PRAGMA foreign_key_check"
                ).fetchall()
                if foreign_key_errors:
                    raise RuntimeError(
                        "Sensitive data migration found invalid "
                        "database references; changes were rolled back."
                    )
    finally:
        if needs_rebuild:
            connection.execute("PRAGMA foreign_keys = ON")

    if needs_rebuild or encrypted_count:
        connection.execute("VACUUM")

    return encrypted_count


@click.command("encrypt-sensitive-data")
def encrypt_sensitive_data_command():
    """Encrypt existing plaintext case descriptions and internal notes."""
    count = migrate_sensitive_fields()
    click.echo(
        f"Encrypted {count} sensitive database field(s)."
    )


def init_app(app):
    app.cli.add_command(encrypt_sensitive_data_command)
