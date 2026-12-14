import sqlite3

from pathlib import Path
from contextlib import contextmanager

import click

from flask import current_app, g


# DATABASE CONNECTION
# get_db() opens SQLite and enables foreign keys for the system.
def get_db():

    if "db" not in g:

        database_path = Path(
            current_app.config["DATABASE_PATH"]
        ).resolve()

        configured_instance_path = current_app.instance_path
        if configured_instance_path is None:
            raise RuntimeError("The Flask instance path is not configured.")

        instance_path = Path(configured_instance_path).resolve()

        if database_path.parent != instance_path:

            raise RuntimeError(
                "Invalid database location."
            )

        instance_path.mkdir(
            parents=True,
            exist_ok=True
        )

        connection = sqlite3.connect(
            str(database_path),
            timeout=10,
            isolation_level=None
        )

        connection.row_factory = sqlite3.Row

        connection.execute(
            "PRAGMA foreign_keys = ON"
        )

        connection.execute(
            "PRAGMA busy_timeout = 10000"
        )

        foreign_keys_enabled = connection.execute(
            "PRAGMA foreign_keys"
        ).fetchone()[0]

        if foreign_keys_enabled != 1:

            connection.close()

            raise RuntimeError(
                "SQLite foreign-key enforcement is disabled."
            )

        g.db = connection

    return g.db


# CLOSE DATABASE CONNECTION
def close_db(_error=None):

    connection = g.pop(
        "db",
        None
    )

    if connection is not None:

        if connection.in_transaction:

            connection.rollback()

        connection.close()


# DATABASE TRANSACTIONS
# transaction() saves changes when an operation succeeds and reverses them if it fails.
@contextmanager
def transaction(immediate=False):

    connection = get_db()

    if connection.in_transaction:

        raise RuntimeError(
            "A database transaction is already active."
        )

    try:

        if immediate:

            connection.execute(
                "BEGIN IMMEDIATE"
            )

        else:

            connection.execute(
                "BEGIN"
            )

        yield connection

        connection.commit()

    except Exception:

        if connection.in_transaction:

            connection.rollback()

        raise


# PARAMETERIZED DATABASE QUERIES
# Parameterized queries help prevent SQL injection.
def query_db(query, parameters=(), one=False):

    connection = get_db()

    cursor = connection.execute(
        query,
        parameters
    )

    try:

        if one:

            return cursor.fetchone()

        return cursor.fetchall()

    finally:

        cursor.close()


# DATABASE MODIFICATIONS
# execute_db() updates one thing at a time and rolls back if something goes wrong.
def execute_db(query, parameters=()):

    with transaction(immediate=True) as connection:

        cursor = connection.execute(
            query,
            parameters
        )

        try:

            last_row_id = cursor.lastrowid

        finally:

            cursor.close()

    return last_row_id


# DATABASE INITIALIZATION
# Executes schema.sql without overwriting an existing database.
def init_db():

    schema_path = (
        Path(__file__).resolve().parent
        / "schema.sql"
    )

    if not schema_path.is_file():

        raise FileNotFoundError(
            "Database schema file was not found."
        )

    schema_sql = schema_path.read_text(
        encoding="utf-8"
    )

    connection = get_db()

    if connection.in_transaction:

        raise RuntimeError(
            "Cannot initialize during a transaction."
        )

    existing_objects = connection.execute(
        """
        SELECT name
        FROM sqlite_master
        WHERE type IN (
            'table',
            'view',
            'trigger',
            'index'
        )
        AND name NOT LIKE 'sqlite_%'
        LIMIT 1
        """
    ).fetchone()

    if existing_objects is not None:

        raise RuntimeError(
            "Database already contains schema objects. "
            "Initialization was stopped to preserve "
            "existing data. Review schema compatibility "
            "and use a separate migration."
        )

    try:

        connection.executescript(
            schema_sql
        )

    except Exception:

        current_app.logger.exception(
            "Database schema initialization failed"
        )

        raise


# FLASK DATABASE INITIALIZATION COMMAND
# init_db_command() tells Flask to set up the database.
@click.command("init-db")
def init_db_command():

    init_db()

    click.echo(
        "SQLite database initialized successfully."
    )


# DATABASE INTEGRATION
# Connects the database helpers to the Flask application.
def init_app(app):

    app.teardown_appcontext(
        close_db
    )

    app.cli.add_command(
        init_db_command
    )

    from .services.field_encryption import init_app as init_field_encryption

    init_field_encryption(app)