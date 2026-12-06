import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterator


DATABASE_PATH = Path(__file__).with_name("investigations.db")


def _connect() -> sqlite3.Connection:
    connection = sqlite3.connect(DATABASE_PATH, timeout=10)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    return connection


@contextmanager
def _connection() -> Iterator[sqlite3.Connection]:
    connection = _connect()
    try:
        with connection:
            yield connection
    finally:
        connection.close()


def initialize_database(demo_password_hash: str) -> None:
    with _connection() as connection:
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                full_name TEXT NOT NULL,
                email TEXT NOT NULL COLLATE NOCASE UNIQUE,
                password_hash TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
            """
        )
        connection.execute(
            """
            INSERT INTO users (full_name, email, password_hash, created_at)
            VALUES (?, ?, ?, ?)
            ON CONFLICT(email) DO NOTHING
            """,
            (
                "Demo Investigator",
                "investigator@cyber.io",
                demo_password_hash,
                datetime.now(timezone.utc).isoformat(timespec="seconds"),
            ),
        )
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS user_settings (
                user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
                hibp_api_key_encrypted TEXT,
                github_token_encrypted TEXT,
                risk_threshold INTEGER NOT NULL DEFAULT 60,
                strict_masking INTEGER NOT NULL DEFAULT 1,
                auto_save_history INTEGER NOT NULL DEFAULT 1
            )
            """
        )
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS investigations (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                created_at TEXT NOT NULL,
                scan_type TEXT NOT NULL,
                target_hash TEXT NOT NULL,
                leak_count INTEGER NOT NULL,
                risk_score INTEGER NOT NULL
            )
            """
        )
        columns = {
            row["name"]
            for row in connection.execute("PRAGMA table_info(investigations)").fetchall()
        }
        if "user_id" not in columns:
            connection.execute(
                "ALTER TABLE investigations ADD COLUMN user_id INTEGER REFERENCES users(id)"
            )
        demo_id = connection.execute(
            "SELECT id FROM users WHERE email = ?",
            ("investigator@cyber.io",),
        ).fetchone()["id"]
        connection.execute(
            "UPDATE investigations SET user_id = ? WHERE user_id IS NULL",
            (demo_id,),
        )
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS tracked_aliases (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                label TEXT NOT NULL,
                alias_email TEXT NOT NULL COLLATE NOCASE,
                created_at TEXT NOT NULL,
                UNIQUE(user_id, alias_email)
            )
            """
        )
        connection.execute(
            """
            INSERT INTO user_settings (user_id)
            SELECT id FROM users
            WHERE id NOT IN (SELECT user_id FROM user_settings)
            """
        )
        connection.execute(
            "CREATE INDEX IF NOT EXISTS idx_investigations_user_created "
            "ON investigations(user_id, id DESC)"
        )


def create_user(full_name: str, email: str, password_hash: str) -> dict:
    created_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
    with _connection() as connection:
        cursor = connection.execute(
            """
            INSERT INTO users (full_name, email, password_hash, created_at)
            VALUES (?, ?, ?, ?)
            """,
            (full_name.strip(), email.strip().lower(), password_hash, created_at),
        )
        user = connection.execute(
            "SELECT id, full_name, email, created_at FROM users WHERE id = ?",
            (cursor.lastrowid,),
        ).fetchone()
        connection.execute(
            "INSERT INTO user_settings (user_id) VALUES (?)",
            (cursor.lastrowid,),
        )
    return dict(user)


def get_user_by_email(email: str) -> dict | None:
    with _connection() as connection:
        user = connection.execute(
            "SELECT * FROM users WHERE email = ?",
            (email.strip().lower(),),
        ).fetchone()
    return dict(user) if user else None


def get_user_by_id(user_id: int) -> dict | None:
    with _connection() as connection:
        user = connection.execute(
            "SELECT id, full_name, email, created_at FROM users WHERE id = ?",
            (user_id,),
        ).fetchone()
    return dict(user) if user else None


def save_investigation(
    user_id: int,
    scan_type: str,
    target_hash: str,
    leak_count: int,
    risk_score: int,
) -> None:
    timestamp = datetime.now(timezone.utc).isoformat(timespec="seconds")
    with _connection() as connection:
        connection.execute(
            """
            INSERT INTO investigations
                (user_id, created_at, scan_type, target_hash, leak_count, risk_score)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (user_id, timestamp, scan_type, target_hash, leak_count, risk_score),
        )


def get_history(user_id: int, query: str | None = None) -> list[dict]:
    search = f"%{query.strip()}%" if query and query.strip() else None
    with _connection() as connection:
        rows = connection.execute(
            """
            SELECT id, created_at, scan_type, target_hash, leak_count, risk_score
            FROM investigations
            WHERE user_id = ?
              AND (? IS NULL OR scan_type LIKE ? OR target_hash LIKE ?)
            ORDER BY id DESC
            LIMIT 200
            """,
            (user_id, search, search, search),
        ).fetchall()
    return [dict(row) for row in rows]


def clear_history(user_id: int) -> None:
    with _connection() as connection:
        connection.execute("DELETE FROM investigations WHERE user_id = ?", (user_id,))


def get_settings(user_id: int) -> dict:
    with _connection() as connection:
        row = connection.execute(
            "SELECT * FROM user_settings WHERE user_id = ?",
            (user_id,),
        ).fetchone()
    if row is None:
        raise LookupError("Settings were not initialized for this account.")
    settings = dict(row)
    return {
        "user_id": settings["user_id"],
        "hibp_api_key_encrypted": settings["hibp_api_key_encrypted"],
        "github_token_encrypted": settings["github_token_encrypted"],
        "risk_threshold": settings["risk_threshold"],
        "strict_masking": bool(settings["strict_masking"]),
        "auto_save_history": bool(settings["auto_save_history"]),
    }


def update_account_settings(
    user_id: int,
    full_name: str,
    values: dict,
    password_hash: str | None = None,
) -> None:
    with _connection() as connection:
        if password_hash:
            connection.execute(
                "UPDATE users SET full_name = ?, password_hash = ? WHERE id = ?",
                (full_name.strip(), password_hash, user_id),
            )
        else:
            connection.execute(
                "UPDATE users SET full_name = ? WHERE id = ?",
                (full_name.strip(), user_id),
            )
        connection.execute(
            """
            UPDATE user_settings
            SET hibp_api_key_encrypted = ?,
                github_token_encrypted = ?,
                risk_threshold = ?,
                strict_masking = ?,
                auto_save_history = ?
            WHERE user_id = ?
            """,
            (
                values["hibp_api_key_encrypted"],
                values["github_token_encrypted"],
                values["risk_threshold"],
                int(values["strict_masking"]),
                int(values["auto_save_history"]),
                user_id,
            ),
        )


def create_alias(user_id: int, label: str, alias_email: str) -> dict:
    timestamp = datetime.now(timezone.utc).isoformat(timespec="seconds")
    with _connection() as connection:
        cursor = connection.execute(
            """
            INSERT INTO tracked_aliases (user_id, label, alias_email, created_at)
            VALUES (?, ?, ?, ?)
            """,
            (user_id, label.strip(), alias_email.strip().lower(), timestamp),
        )
        row = connection.execute(
            "SELECT id, label, alias_email, created_at FROM tracked_aliases WHERE id = ?",
            (cursor.lastrowid,),
        ).fetchone()
    return dict(row)


def get_aliases(user_id: int) -> list[dict]:
    with _connection() as connection:
        rows = connection.execute(
            """
            SELECT id, label, alias_email, created_at
            FROM tracked_aliases WHERE user_id = ?
            ORDER BY id DESC
            """,
            (user_id,),
        ).fetchall()
    return [dict(row) for row in rows]


def find_alias(user_id: int, alias_email: str) -> dict | None:
    with _connection() as connection:
        row = connection.execute(
            """
            SELECT id, label, alias_email, created_at
            FROM tracked_aliases WHERE user_id = ? AND alias_email = ?
            """,
            (user_id, alias_email.strip().lower()),
        ).fetchone()
    return dict(row) if row else None


def delete_alias(user_id: int, alias_id: int) -> bool:
    with _connection() as connection:
        cursor = connection.execute(
            "DELETE FROM tracked_aliases WHERE user_id = ? AND id = ?",
            (user_id, alias_id),
        )
    return cursor.rowcount > 0


def delete_user_data(user_id: int) -> None:
    with _connection() as connection:
        connection.execute("DELETE FROM investigations WHERE user_id = ?", (user_id,))
        connection.execute("DELETE FROM tracked_aliases WHERE user_id = ?", (user_id,))
