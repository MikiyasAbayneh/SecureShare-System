import sqlite3
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path

from flask_login import UserMixin
from werkzeug.security import generate_password_hash

DATABASE_NAME = "secure_auth.db"
PASSWORD_MIN_LENGTH = 12
MAX_FAILED_ATTEMPTS = 5
LOCKOUT_MINUTES = 15


@dataclass
class User(UserMixin):
    id: int
    username: str
    password: str


@dataclass
class StoredFile:
    id: int
    filename: str
    original_filename: str
    owner_id: int
    uploaded_at: str


def _dict_factory(cursor, row):
    return {column[0]: row[index] for index, column in enumerate(cursor.description)}


def get_database_path(app):
    return Path(app.instance_path) / DATABASE_NAME


def get_connection(app):
    connection = sqlite3.connect(get_database_path(app))
    connection.row_factory = _dict_factory
    return connection


def init_db(app):
    Path(app.instance_path).mkdir(parents=True, exist_ok=True)
    with get_connection(app) as connection:
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE,
                password TEXT NOT NULL
            )
            """
        )
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS login_attempts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                subject TEXT NOT NULL UNIQUE,
                failure_count INTEGER NOT NULL DEFAULT 0,
                first_failure_at TEXT,
                locked_until TEXT
            )
            """
        )
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS files (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                filename TEXT NOT NULL UNIQUE,
                original_filename TEXT NOT NULL,
                owner_id INTEGER NOT NULL,
                uploaded_at TEXT NOT NULL,
                FOREIGN KEY (owner_id) REFERENCES users (id)
            )
            """
        )


def get_user_by_id(app, user_id):
    with get_connection(app) as connection:
        row = connection.execute(
            "SELECT id, username, password FROM users WHERE id = ?",
            (user_id,),
        ).fetchone()
    return User(**row) if row else None


def get_user_by_username(app, username):
    with get_connection(app) as connection:
        row = connection.execute(
            "SELECT id, username, password FROM users WHERE username = ?",
            (username,),
        ).fetchone()
    return User(**row) if row else None


def create_user(app, username, password):
    password_hash = generate_password_hash(password)
    with get_connection(app) as connection:
        cursor = connection.execute(
            "INSERT INTO users (username, password) VALUES (?, ?)",
            (username, password_hash),
        )
        user_id = cursor.lastrowid
    return get_user_by_id(app, user_id)


def validate_username(username):
    if not username:
        return "Username is required."
    if not username.isascii():
        return "Username must use ASCII characters only."
    if not username.replace("_", "").replace("-", "").isalnum():
        return "Username may contain letters, numbers, underscores, and hyphens only."
    if len(username) < 3 or len(username) > 32:
        return "Username must be between 3 and 32 characters."
    return None


def validate_password(password):
    if not password:
        return "Password is required."
    if len(password) < PASSWORD_MIN_LENGTH:
        return f"Password must be at least {PASSWORD_MIN_LENGTH} characters long."
    if password.lower() == password or password.upper() == password:
        return "Password must include both uppercase and lowercase characters."
    if not any(character.isdigit() for character in password):
        return "Password must include at least one number."
    if password.isalnum():
        return "Password must include at least one special character."
    return None


def _utcnow():
    return datetime.now(timezone.utc)


def _parse_timestamp(value):
    return datetime.fromisoformat(value) if value else None


def is_locked_out(app, subject):
    with get_connection(app) as connection:
        row = connection.execute(
            """
            SELECT failure_count, first_failure_at, locked_until
            FROM login_attempts
            WHERE subject = ?
            """,
            (subject,),
        ).fetchone()

    if not row:
        return False, None

    locked_until = _parse_timestamp(row["locked_until"])
    if locked_until and locked_until > _utcnow():
        return True, locked_until

    if locked_until and locked_until <= _utcnow():
        clear_login_failures(app, subject)

    return False, None


def record_login_failure(app, subject):
    now = _utcnow()
    with get_connection(app) as connection:
        row = connection.execute(
            """
            SELECT failure_count, first_failure_at, locked_until
            FROM login_attempts
            WHERE subject = ?
            """,
            (subject,),
        ).fetchone()

        if not row:
            connection.execute(
                """
                INSERT INTO login_attempts (subject, failure_count, first_failure_at, locked_until)
                VALUES (?, ?, ?, ?)
                """,
                (subject, 1, now.isoformat(), None),
            )
            return

        first_failure_at = _parse_timestamp(row["first_failure_at"]) or now
        failure_count = row["failure_count"]

        if first_failure_at + timedelta(minutes=LOCKOUT_MINUTES) <= now:
            failure_count = 0
            first_failure_at = now

        failure_count += 1
        locked_until = None
        if failure_count >= MAX_FAILED_ATTEMPTS:
            locked_until = (now + timedelta(minutes=LOCKOUT_MINUTES)).isoformat()

        connection.execute(
            """
            UPDATE login_attempts
            SET failure_count = ?, first_failure_at = ?, locked_until = ?
            WHERE subject = ?
            """,
            (failure_count, first_failure_at.isoformat(), locked_until, subject),
        )


def clear_login_failures(app, subject):
    with get_connection(app) as connection:
        connection.execute(
            "DELETE FROM login_attempts WHERE subject = ?",
            (subject,),
        )


def create_file_record(app, filename, original_filename, owner_id):
    uploaded_at = _utcnow().isoformat()
    with get_connection(app) as connection:
        cursor = connection.execute(
            """
            INSERT INTO files (filename, original_filename, owner_id, uploaded_at)
            VALUES (?, ?, ?, ?)
            """,
            (filename, original_filename, owner_id, uploaded_at),
        )
        file_id = cursor.lastrowid
    return get_file_by_id(app, file_id)


def get_file_by_id(app, file_id):
    with get_connection(app) as connection:
        row = connection.execute(
            """
            SELECT id, filename, original_filename, owner_id, uploaded_at
            FROM files
            WHERE id = ?
            """,
            (file_id,),
        ).fetchone()
    return StoredFile(**row) if row else None


def get_files_for_user(app, owner_id):
    with get_connection(app) as connection:
        rows = connection.execute(
            """
            SELECT id, filename, original_filename, owner_id, uploaded_at
            FROM files
            WHERE owner_id = ?
            ORDER BY uploaded_at DESC
            """,
            (owner_id,),
        ).fetchall()
    return [StoredFile(**row) for row in rows]
