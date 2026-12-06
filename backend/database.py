import json
import sqlite3
import time
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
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


def _ensure_columns(connection: sqlite3.Connection, table: str, columns: dict[str, str]) -> None:
    existing = {
        row["name"]
        for row in connection.execute(f"PRAGMA table_info({table})").fetchall()
    }
    for name, definition in columns.items():
        if name not in existing:
            connection.execute(f"ALTER TABLE {table} ADD COLUMN {name} {definition}")


def initialize_database(demo_password_hash: str | None = None) -> None:
    with _connection() as connection:
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                full_name TEXT NOT NULL,
                email TEXT NOT NULL COLLATE NOCASE UNIQUE,
                password_hash TEXT NOT NULL,
                created_at TEXT NOT NULL,
                plan TEXT NOT NULL DEFAULT 'free',
                subscription_status TEXT NOT NULL DEFAULT 'free'
            )
            """
        )
        _ensure_columns(connection, "users", {
            "plan": "TEXT NOT NULL DEFAULT 'free'",
            "subscription_status": "TEXT NOT NULL DEFAULT 'free'",
        })
        if demo_password_hash:
            connection.execute(
                """
                INSERT INTO users (full_name, email, password_hash, created_at)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(email) DO UPDATE SET password_hash = excluded.password_hash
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
                auto_save_history INTEGER NOT NULL DEFAULT 1,
                totp_secret_encrypted TEXT,
                totp_enabled INTEGER NOT NULL DEFAULT 0,
                totp_recovery_hashes_json TEXT NOT NULL DEFAULT '[]'
            )
            """
        )
        _ensure_columns(connection, "user_settings", {
            "totp_secret_encrypted": "TEXT",
            "totp_enabled": "INTEGER NOT NULL DEFAULT 0",
            "totp_recovery_hashes_json": "TEXT NOT NULL DEFAULT '[]'",
        })
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS organizations (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                owner_user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                plan TEXT NOT NULL DEFAULT 'free',
                subscription_status TEXT NOT NULL DEFAULT 'free',
                created_at TEXT NOT NULL
            )
            """
        )
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS organization_memberships (
                organization_id INTEGER NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                role TEXT NOT NULL CHECK (role IN ('admin', 'member', 'viewer')),
                created_at TEXT NOT NULL,
                PRIMARY KEY (organization_id, user_id)
            )
            """
        )
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS organization_invitations (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                organization_id INTEGER NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
                email TEXT NOT NULL COLLATE NOCASE,
                role TEXT NOT NULL CHECK (role IN ('admin', 'member', 'viewer')),
                token_hash TEXT NOT NULL UNIQUE,
                invited_by INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                created_at TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                accepted_at TEXT
            )
            """
        )
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS investigations (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                organization_id INTEGER REFERENCES organizations(id) ON DELETE CASCADE,
                created_at TEXT NOT NULL,
                scan_type TEXT NOT NULL,
                target_hash TEXT NOT NULL,
                leak_count INTEGER NOT NULL,
                risk_score INTEGER NOT NULL,
                status TEXT NOT NULL DEFAULT 'completed',
                details_json TEXT NOT NULL DEFAULT '[]',
                severity_counts_json TEXT NOT NULL DEFAULT '{}',
                category_counts_json TEXT NOT NULL DEFAULT '{}'
            )
            """
        )
        _ensure_columns(connection, "investigations", {
            "user_id": "INTEGER REFERENCES users(id)",
            "organization_id": "INTEGER REFERENCES organizations(id) ON DELETE CASCADE",
            "status": "TEXT NOT NULL DEFAULT 'completed'",
            "details_json": "TEXT NOT NULL DEFAULT '[]'",
            "severity_counts_json": "TEXT NOT NULL DEFAULT '{}'",
            "category_counts_json": "TEXT NOT NULL DEFAULT '{}'",
        })
        fallback_owner = connection.execute(
            "SELECT id FROM users WHERE email = ?",
            ("investigator@cyber.io",),
        ).fetchone()
        if fallback_owner is None:
            fallback_owner = connection.execute("SELECT id FROM users ORDER BY id LIMIT 1").fetchone()
        if fallback_owner:
            connection.execute(
                "UPDATE investigations SET user_id = ? WHERE user_id IS NULL",
                (fallback_owner["id"],),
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
            CREATE TABLE IF NOT EXISTS auth_sessions (
                jti TEXT PRIMARY KEY,
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                created_at TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                revoked_at TEXT
            )
            """
        )
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS auth_challenges (
                jti TEXT PRIMARY KEY,
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                expires_at TEXT NOT NULL,
                consumed_at TEXT
            )
            """
        )
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS password_reset_tokens (
                token_hash TEXT PRIMARY KEY,
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                created_at TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                used_at TEXT
            )
            """
        )
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS auth_rate_limit_buckets (
                bucket_key TEXT PRIMARY KEY,
                window_started_at INTEGER NOT NULL,
                request_count INTEGER NOT NULL CHECK (request_count > 0)
            )
            """
        )
        connection.execute(
            "CREATE INDEX IF NOT EXISTS idx_auth_rate_limit_window "
            "ON auth_rate_limit_buckets(window_started_at)"
        )
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS usage_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                organization_id INTEGER REFERENCES organizations(id) ON DELETE CASCADE,
                event_type TEXT NOT NULL,
                created_at TEXT NOT NULL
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
        connection.execute(
            "CREATE INDEX IF NOT EXISTS idx_investigations_org_created "
            "ON investigations(organization_id, id DESC)"
        )
        connection.execute(
            "CREATE INDEX IF NOT EXISTS idx_sessions_user_active "
            "ON auth_sessions(user_id, expires_at, revoked_at)"
        )
        connection.execute(
            "CREATE INDEX IF NOT EXISTS idx_usage_user_created "
            "ON usage_events(user_id, created_at)"
        )
        connection.execute(
            "CREATE INDEX IF NOT EXISTS idx_usage_org_created "
            "ON usage_events(organization_id, created_at)"
        )


def disable_seeded_demo_account(password_hash: str) -> bool:
    timestamp = datetime.now(timezone.utc).isoformat(timespec="seconds")
    with _connection() as connection:
        user = connection.execute(
            "SELECT id FROM users WHERE email = ?",
            ("investigator@cyber.io",),
        ).fetchone()
        if user is None:
            return False
        connection.execute(
            "UPDATE users SET password_hash = ? WHERE id = ?",
            (password_hash, user["id"]),
        )
        connection.execute(
            "UPDATE auth_sessions SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL",
            (timestamp, user["id"]),
        )
    return True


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


def get_user_auth_by_id(user_id: int) -> dict | None:
    with _connection() as connection:
        user = connection.execute(
            "SELECT * FROM users WHERE id = ?",
            (user_id,),
        ).fetchone()
    return dict(user) if user else None


def create_auth_session(jti: str, user_id: int, expires_at: str) -> None:
    with _connection() as connection:
        connection.execute(
            "INSERT INTO auth_sessions (jti, user_id, created_at, expires_at) VALUES (?, ?, ?, ?)",
            (jti, user_id, datetime.now(timezone.utc).isoformat(timespec="seconds"), expires_at),
        )


def create_auth_challenge(jti: str, user_id: int, expires_at: str) -> None:
    with _connection() as connection:
        connection.execute(
            "INSERT INTO auth_challenges (jti, user_id, expires_at) VALUES (?, ?, ?)",
            (jti, user_id, expires_at),
        )


def consume_auth_challenge(jti: str, user_id: int) -> bool:
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    with _connection() as connection:
        cursor = connection.execute(
            """
            UPDATE auth_challenges SET consumed_at = ?
            WHERE jti = ? AND user_id = ? AND consumed_at IS NULL AND expires_at > ?
            """,
            (now, jti, user_id, now),
        )
    return cursor.rowcount > 0


def is_auth_session_active(jti: str, user_id: int) -> bool:
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    with _connection() as connection:
        row = connection.execute(
            """
            SELECT 1 FROM auth_sessions
            WHERE jti = ? AND user_id = ? AND revoked_at IS NULL AND expires_at > ?
            """,
            (jti, user_id, now),
        ).fetchone()
    return row is not None


def revoke_auth_session(jti: str, user_id: int) -> bool:
    with _connection() as connection:
        cursor = connection.execute(
            """
            UPDATE auth_sessions SET revoked_at = ?
            WHERE jti = ? AND user_id = ? AND revoked_at IS NULL
            """,
            (datetime.now(timezone.utc).isoformat(timespec="seconds"), jti, user_id),
        )
    return cursor.rowcount > 0


def revoke_user_sessions(user_id: int, except_jti: str | None = None) -> int:
    timestamp = datetime.now(timezone.utc).isoformat(timespec="seconds")
    with _connection() as connection:
        cursor = connection.execute(
            """
            UPDATE auth_sessions SET revoked_at = ?
            WHERE user_id = ? AND revoked_at IS NULL AND (? IS NULL OR jti != ?)
            """,
            (timestamp, user_id, except_jti, except_jti),
        )
    return cursor.rowcount


def get_auth_sessions(user_id: int) -> list[dict]:
    with _connection() as connection:
        rows = connection.execute(
            """
            SELECT jti, created_at, expires_at
            FROM auth_sessions
            WHERE user_id = ? AND revoked_at IS NULL AND expires_at > ?
            ORDER BY created_at DESC
            """,
            (user_id, datetime.now(timezone.utc).isoformat(timespec="seconds")),
        ).fetchall()
    return [dict(row) for row in rows]


def create_password_reset_token(user_id: int, token_hash: str, expires_at: str) -> None:
    timestamp = datetime.now(timezone.utc).isoformat(timespec="seconds")
    with _connection() as connection:
        connection.execute(
            "UPDATE password_reset_tokens SET used_at = ? WHERE user_id = ? AND used_at IS NULL",
            (timestamp, user_id),
        )
        connection.execute(
            """
            INSERT INTO password_reset_tokens (token_hash, user_id, created_at, expires_at)
            VALUES (?, ?, ?, ?)
            """,
            (token_hash, user_id, timestamp, expires_at),
        )


def consume_password_reset_token(token_hash: str, password_hash: str) -> int | None:
    timestamp = datetime.now(timezone.utc).isoformat(timespec="seconds")
    with _connection() as connection:
        connection.execute("BEGIN IMMEDIATE")
        row = connection.execute(
            """
            SELECT user_id FROM password_reset_tokens
            WHERE token_hash = ? AND used_at IS NULL AND expires_at > ?
            """,
            (token_hash, timestamp),
        ).fetchone()
        if row is None:
            return None
        user_id = row["user_id"]
        connection.execute(
            "UPDATE users SET password_hash = ? WHERE id = ?",
            (password_hash, user_id),
        )
        connection.execute(
            "UPDATE password_reset_tokens SET used_at = ? WHERE token_hash = ?",
            (timestamp, token_hash),
        )
        connection.execute(
            "UPDATE auth_sessions SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL",
            (timestamp, user_id),
        )
    return user_id


def consume_auth_rate_limit(
    bucket_key: str,
    limit: int,
    window_seconds: int,
    now: int | None = None,
) -> tuple[bool, int]:
    if limit < 1 or window_seconds < 1:
        raise ValueError("Rate-limit count and window must be positive.")
    timestamp = int(time.time()) if now is None else now
    window_start = timestamp - timestamp % window_seconds
    with _connection() as connection:
        connection.execute("BEGIN IMMEDIATE")
        row = connection.execute(
            "SELECT window_started_at, request_count FROM auth_rate_limit_buckets "
            "WHERE bucket_key = ?",
            (bucket_key,),
        ).fetchone()
        if row is not None and row["window_started_at"] == window_start:
            request_count = row["request_count"] + 1
            connection.execute(
                "UPDATE auth_rate_limit_buckets SET request_count = ? WHERE bucket_key = ?",
                (request_count, bucket_key),
            )
        else:
            request_count = 1
            connection.execute(
                """
                INSERT INTO auth_rate_limit_buckets (bucket_key, window_started_at, request_count)
                VALUES (?, ?, ?)
                ON CONFLICT(bucket_key) DO UPDATE SET
                    window_started_at = excluded.window_started_at,
                    request_count = excluded.request_count
                """,
                (bucket_key, window_start, request_count),
            )
        connection.execute(
            "DELETE FROM auth_rate_limit_buckets WHERE window_started_at < ?",
            (timestamp - 86400,),
        )
    retry_after = max(1, window_start + window_seconds - timestamp)
    return request_count <= limit, retry_after


def get_two_factor_settings(user_id: int) -> dict:
    with _connection() as connection:
        row = connection.execute(
            """
            SELECT totp_secret_encrypted, totp_enabled, totp_recovery_hashes_json
            FROM user_settings WHERE user_id = ?
            """,
            (user_id,),
        ).fetchone()
    if row is None:
        raise LookupError("Settings were not initialized for this account.")
    return {
        "secret_encrypted": row["totp_secret_encrypted"],
        "enabled": bool(row["totp_enabled"]),
        "recovery_hashes": json.loads(row["totp_recovery_hashes_json"] or "[]"),
    }


def save_pending_two_factor_secret(user_id: int, secret_encrypted: str) -> None:
    with _connection() as connection:
        connection.execute(
            """
            UPDATE user_settings SET totp_secret_encrypted = ?, totp_enabled = 0,
                totp_recovery_hashes_json = '[]'
            WHERE user_id = ?
            """,
            (secret_encrypted, user_id),
        )


def enable_two_factor(user_id: int, recovery_hashes: list[str]) -> bool:
    with _connection() as connection:
        cursor = connection.execute(
            """
            UPDATE user_settings SET totp_enabled = 1, totp_recovery_hashes_json = ?
            WHERE user_id = ? AND totp_secret_encrypted IS NOT NULL AND totp_enabled = 0
            """,
            (json.dumps(recovery_hashes), user_id),
        )
    return cursor.rowcount > 0


def consume_recovery_code(user_id: int, recovery_hash: str) -> bool:
    with _connection() as connection:
        connection.execute("BEGIN IMMEDIATE")
        row = connection.execute(
            "SELECT totp_recovery_hashes_json FROM user_settings WHERE user_id = ? AND totp_enabled = 1",
            (user_id,),
        ).fetchone()
        if row is None:
            return False
        recovery_hashes = json.loads(row["totp_recovery_hashes_json"] or "[]")
        if recovery_hash not in recovery_hashes:
            return False
        recovery_hashes.remove(recovery_hash)
        connection.execute(
            "UPDATE user_settings SET totp_recovery_hashes_json = ? WHERE user_id = ?",
            (json.dumps(recovery_hashes), user_id),
        )
    return True


def disable_two_factor(user_id: int) -> None:
    with _connection() as connection:
        connection.execute(
            """
            UPDATE user_settings SET totp_secret_encrypted = NULL, totp_enabled = 0,
                totp_recovery_hashes_json = '[]'
            WHERE user_id = ?
            """,
            (user_id,),
        )


def create_organization(user_id: int, name: str) -> dict:
    timestamp = datetime.now(timezone.utc).isoformat(timespec="seconds")
    with _connection() as connection:
        cursor = connection.execute(
            """
            INSERT INTO organizations (name, owner_user_id, created_at)
            VALUES (?, ?, ?)
            """,
            (name.strip(), user_id, timestamp),
        )
        organization_id = cursor.lastrowid
        connection.execute(
            """
            INSERT INTO organization_memberships (organization_id, user_id, role, created_at)
            VALUES (?, ?, 'admin', ?)
            """,
            (organization_id, user_id, timestamp),
        )
        row = connection.execute(
            "SELECT * FROM organizations WHERE id = ?",
            (organization_id,),
        ).fetchone()
    return dict(row)


def get_organization(organization_id: int) -> dict | None:
    with _connection() as connection:
        row = connection.execute(
            "SELECT * FROM organizations WHERE id = ?",
            (organization_id,),
        ).fetchone()
    return dict(row) if row else None


def get_organization_membership(organization_id: int, user_id: int) -> dict | None:
    with _connection() as connection:
        row = connection.execute(
            """
            SELECT m.organization_id, m.user_id, m.role, m.created_at,
                   o.name AS organization_name, o.owner_user_id, o.plan,
                   o.subscription_status
            FROM organization_memberships m
            JOIN organizations o ON o.id = m.organization_id
            WHERE m.organization_id = ? AND m.user_id = ?
            """,
            (organization_id, user_id),
        ).fetchone()
    return dict(row) if row else None


def list_organizations(user_id: int) -> list[dict]:
    with _connection() as connection:
        rows = connection.execute(
            """
            SELECT o.id, o.name, o.owner_user_id, o.plan, o.subscription_status,
                   o.created_at, m.role
            FROM organizations o
            JOIN organization_memberships m ON m.organization_id = o.id
            WHERE m.user_id = ?
            ORDER BY o.name COLLATE NOCASE
            """,
            (user_id,),
        ).fetchall()
    return [dict(row) for row in rows]


def list_organization_members(organization_id: int) -> list[dict]:
    with _connection() as connection:
        rows = connection.execute(
            """
            SELECT u.id AS user_id, u.full_name, u.email, m.role, m.created_at
            FROM organization_memberships m
            JOIN users u ON u.id = m.user_id
            WHERE m.organization_id = ?
            ORDER BY CASE m.role WHEN 'admin' THEN 0 WHEN 'member' THEN 1 ELSE 2 END,
                     u.full_name COLLATE NOCASE
            """,
            (organization_id,),
        ).fetchall()
    return [dict(row) for row in rows]


def create_organization_invitation(
    organization_id: int,
    email: str,
    role: str,
    token_hash: str,
    invited_by: int,
    expires_at: str,
) -> dict:
    timestamp = datetime.now(timezone.utc).isoformat(timespec="seconds")
    with _connection() as connection:
        cursor = connection.execute(
            """
            INSERT INTO organization_invitations
                (organization_id, email, role, token_hash, invited_by, created_at, expires_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (organization_id, email.strip().lower(), role, token_hash, invited_by, timestamp, expires_at),
        )
        row = connection.execute(
            """
            SELECT id, organization_id, email, role, created_at, expires_at
            FROM organization_invitations WHERE id = ?
            """,
            (cursor.lastrowid,),
        ).fetchone()
    return dict(row)


def accept_organization_invitation(token_hash: str, user_id: int, email: str) -> dict | None:
    timestamp = datetime.now(timezone.utc).isoformat(timespec="seconds")
    with _connection() as connection:
        connection.execute("BEGIN IMMEDIATE")
        invitation = connection.execute(
            """
            SELECT * FROM organization_invitations
            WHERE token_hash = ? AND accepted_at IS NULL AND expires_at > ?
            """,
            (token_hash, timestamp),
        ).fetchone()
        if invitation is None or invitation["email"].lower() != email.strip().lower():
            return None
        connection.execute(
            """
            INSERT OR IGNORE INTO organization_memberships
                (organization_id, user_id, role, created_at)
            VALUES (?, ?, ?, ?)
            """,
            (invitation["organization_id"], user_id, invitation["role"], timestamp),
        )
        connection.execute(
            "UPDATE organization_invitations SET accepted_at = ? WHERE id = ?",
            (timestamp, invitation["id"]),
        )
        organization = connection.execute(
            "SELECT id, name, plan, subscription_status FROM organizations WHERE id = ?",
            (invitation["organization_id"],),
        ).fetchone()
        membership = connection.execute(
            """
            SELECT role FROM organization_memberships
            WHERE organization_id = ? AND user_id = ?
            """,
            (invitation["organization_id"], user_id),
        ).fetchone()
    return {**dict(organization), "role": membership["role"]}


def update_organization_member_role(
    organization_id: int,
    member_user_id: int,
    role: str,
) -> bool:
    with _connection() as connection:
        connection.execute("BEGIN IMMEDIATE")
        organization = connection.execute(
            "SELECT owner_user_id FROM organizations WHERE id = ?",
            (organization_id,),
        ).fetchone()
        current = connection.execute(
            "SELECT role FROM organization_memberships WHERE organization_id = ? AND user_id = ?",
            (organization_id, member_user_id),
        ).fetchone()
        if organization is None or current is None:
            return False
        if organization["owner_user_id"] == member_user_id and role != "admin":
            return False
        if current["role"] == "admin" and role != "admin":
            admins = connection.execute(
                "SELECT COUNT(*) AS count FROM organization_memberships WHERE organization_id = ? AND role = 'admin'",
                (organization_id,),
            ).fetchone()["count"]
            if admins <= 1:
                return False
        connection.execute(
            "UPDATE organization_memberships SET role = ? WHERE organization_id = ? AND user_id = ?",
            (role, organization_id, member_user_id),
        )
    return True


def remove_organization_member(organization_id: int, member_user_id: int) -> bool:
    with _connection() as connection:
        connection.execute("BEGIN IMMEDIATE")
        organization = connection.execute(
            "SELECT owner_user_id FROM organizations WHERE id = ?",
            (organization_id,),
        ).fetchone()
        current = connection.execute(
            "SELECT role FROM organization_memberships WHERE organization_id = ? AND user_id = ?",
            (organization_id, member_user_id),
        ).fetchone()
        if organization is None or current is None or organization["owner_user_id"] == member_user_id:
            return False
        if current["role"] == "admin":
            admins = connection.execute(
                "SELECT COUNT(*) AS count FROM organization_memberships WHERE organization_id = ? AND role = 'admin'",
                (organization_id,),
            ).fetchone()["count"]
            if admins <= 1:
                return False
        connection.execute(
            "DELETE FROM organization_memberships WHERE organization_id = ? AND user_id = ?",
            (organization_id, member_user_id),
        )
    return True


def delete_organization(organization_id: int, owner_user_id: int) -> bool:
    with _connection() as connection:
        cursor = connection.execute(
            "DELETE FROM organizations WHERE id = ? AND owner_user_id = ?",
            (organization_id, owner_user_id),
        )
    return cursor.rowcount > 0


def set_subscription_plan(
    user_id: int,
    organization_id: int | None,
    plan: str,
    subscription_status: str,
) -> None:
    table = "organizations" if organization_id is not None else "users"
    key = "id" if organization_id is not None else "id"
    identifier = organization_id if organization_id is not None else user_id
    with _connection() as connection:
        connection.execute(
            f"UPDATE {table} SET plan = ?, subscription_status = ? WHERE {key} = ?",
            (plan, subscription_status, identifier),
        )


def get_subscription_usage(user_id: int, organization_id: int | None = None) -> dict:
    now = datetime.now(timezone.utc)
    month_start = now.replace(day=1, hour=0, minute=0, second=0, microsecond=0).isoformat(timespec="seconds")
    with _connection() as connection:
        if organization_id is not None:
            subscription = connection.execute(
                "SELECT plan, subscription_status FROM organizations WHERE id = ?",
                (organization_id,),
            ).fetchone()
            usage = connection.execute(
                "SELECT COUNT(*) AS used FROM usage_events WHERE organization_id = ? AND created_at >= ?",
                (organization_id, month_start),
            ).fetchone()
        else:
            subscription = connection.execute(
                "SELECT plan, subscription_status FROM users WHERE id = ?",
                (user_id,),
            ).fetchone()
            usage = connection.execute(
                """
                SELECT COUNT(*) AS used FROM usage_events
                WHERE user_id = ? AND organization_id IS NULL AND created_at >= ?
                """,
                (user_id, month_start),
            ).fetchone()
    if subscription is None:
        raise LookupError("Subscription was not found.")
    return {
        "plan": subscription["plan"],
        "subscription_status": subscription["subscription_status"],
        "used": usage["used"],
        "period_start": month_start,
        "period_end": (now.replace(day=1, hour=0, minute=0, second=0, microsecond=0) + timedelta(days=32)).replace(day=1).isoformat(timespec="seconds"),
    }


def consume_usage(
    user_id: int,
    organization_id: int | None,
    event_type: str,
    monthly_limit: int,
) -> tuple[bool, int]:
    now = datetime.now(timezone.utc)
    month_start = now.replace(day=1, hour=0, minute=0, second=0, microsecond=0).isoformat(timespec="seconds")
    timestamp = now.isoformat(timespec="seconds")
    with _connection() as connection:
        connection.execute("BEGIN IMMEDIATE")
        if organization_id is None:
            used = connection.execute(
                """
                SELECT COUNT(*) AS used FROM usage_events
                WHERE user_id = ? AND organization_id IS NULL AND created_at >= ?
                """,
                (user_id, month_start),
            ).fetchone()["used"]
        else:
            used = connection.execute(
                "SELECT COUNT(*) AS used FROM usage_events WHERE organization_id = ? AND created_at >= ?",
                (organization_id, month_start),
            ).fetchone()["used"]
        if used >= monthly_limit:
            return False, used
        connection.execute(
            """
            INSERT INTO usage_events (user_id, organization_id, event_type, created_at)
            VALUES (?, ?, ?, ?)
            """,
            (user_id, organization_id, event_type, timestamp),
        )
    return True, used + 1


def save_investigation(
    user_id: int,
    scan_type: str,
    target_hash: str,
    leak_count: int,
    risk_score: int,
    findings: list[dict] | None = None,
    organization_id: int | None = None,
) -> None:
    timestamp = datetime.now(timezone.utc).isoformat(timespec="seconds")
    saved_findings = findings or []
    severity_counts: dict[str, int] = {}
    category_counts: dict[str, int] = {}
    for finding in saved_findings:
        severity = str(finding.get("severity", "Informational")).title()
        category = str(finding.get("type", "Other"))
        severity_counts[severity] = severity_counts.get(severity, 0) + 1
        category_counts[category] = category_counts.get(category, 0) + 1
    with _connection() as connection:
        connection.execute(
            """
            INSERT INTO investigations
                (user_id, organization_id, created_at, scan_type, target_hash, leak_count,
                 risk_score, details_json, severity_counts_json, category_counts_json)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                user_id,
                organization_id,
                timestamp,
                scan_type,
                target_hash,
                leak_count,
                risk_score,
                json.dumps(saved_findings),
                json.dumps(severity_counts),
                json.dumps(category_counts),
            ),
        )


def get_history(
    user_id: int,
    query: str | None = None,
    page: int = 1,
    page_size: int = 50,
    scan_type: str | None = None,
    sort_order: str = "desc",
    organization_id: int | None = None,
) -> dict:
    search = f"%{query.strip()}%" if query and query.strip() else None
    order = "ASC" if sort_order == "asc" else "DESC"
    with _connection() as connection:
        organization_filter = (
            "organization_id = ?" if organization_id is not None else "user_id = ? AND organization_id IS NULL"
        )
        identity = organization_id if organization_id is not None else user_id
        filters = f"{organization_filter} AND (? IS NULL OR scan_type = ?) AND (? IS NULL OR scan_type LIKE ? OR target_hash LIKE ?)"
        total = connection.execute(
            f"SELECT COUNT(*) AS total FROM investigations WHERE {filters}",
            (identity, scan_type, scan_type, search, search, search),
        ).fetchone()["total"]
        rows = connection.execute(
            f"""
            SELECT id, user_id, created_at, scan_type, target_hash, leak_count, risk_score
            FROM investigations
            WHERE {filters}
            ORDER BY id {order}
            LIMIT ? OFFSET ?
            """,
            (identity, scan_type, scan_type, search, search, search, page_size, (page - 1) * page_size),
        ).fetchall()
    return {
        "items": [dict(row) for row in rows],
        "total": total,
        "page": page,
        "page_size": page_size,
        "pages": (total + page_size - 1) // page_size,
    }


def get_investigation(user_id: int, investigation_id: int, organization_id: int | None = None) -> dict | None:
    with _connection() as connection:
        if organization_id is None:
            row = connection.execute(
                """
                SELECT id, user_id, organization_id, created_at, scan_type, target_hash,
                       leak_count, risk_score, status, details_json,
                       severity_counts_json, category_counts_json
                FROM investigations
                WHERE id = ? AND user_id = ? AND organization_id IS NULL
                """,
                (investigation_id, user_id),
            ).fetchone()
        else:
            row = connection.execute(
                """
                SELECT id, user_id, organization_id, created_at, scan_type, target_hash,
                       leak_count, risk_score, status, details_json,
                       severity_counts_json, category_counts_json
                FROM investigations WHERE id = ? AND organization_id = ?
                """,
                (investigation_id, organization_id),
            ).fetchone()
    if row is None:
        return None
    result = dict(row)
    result["findings"] = json.loads(result.pop("details_json") or "[]")
    result["severity_counts"] = json.loads(result.pop("severity_counts_json") or "{}")
    result["category_counts"] = json.loads(result.pop("category_counts_json") or "{}")
    return result


def delete_investigation(user_id: int, investigation_id: int, organization_id: int | None = None) -> bool:
    with _connection() as connection:
        if organization_id is None:
            cursor = connection.execute(
                "DELETE FROM investigations WHERE id = ? AND user_id = ? AND organization_id IS NULL",
                (investigation_id, user_id),
            )
        else:
            cursor = connection.execute(
                "DELETE FROM investigations WHERE id = ? AND organization_id = ?",
                (investigation_id, organization_id),
            )
    return cursor.rowcount > 0


def get_dashboard_summary(
    user_id: int,
    alert_threshold: int,
    organization_id: int | None = None,
) -> dict:
    cutoff = (datetime.now(timezone.utc) - timedelta(days=29)).isoformat(timespec="seconds")
    filter_clause = "organization_id = ?" if organization_id is not None else "user_id = ? AND organization_id IS NULL"
    identity = organization_id if organization_id is not None else user_id
    with _connection() as connection:
        metrics = connection.execute(
            f"""
            SELECT
                COUNT(*) AS total_investigations,
                COALESCE(SUM(
                    CASE WHEN scan_type IN ('text', 'file') THEN leak_count ELSE 0 END
                ), 0) AS sensitive_data_detections,
                COALESCE(SUM(CASE WHEN risk_score >= 70 THEN 1 ELSE 0 END), 0)
                    AS critical_investigations,
                COALESCE(SUM(CASE WHEN risk_score >= 40 AND risk_score < 70 THEN 1 ELSE 0 END), 0)
                    AS elevated_investigations,
                COALESCE(SUM(CASE WHEN risk_score < 40 THEN 1 ELSE 0 END), 0)
                    AS low_risk_investigations,
                COALESCE(SUM(CASE WHEN risk_score >= ? THEN 1 ELSE 0 END), 0)
                    AS alert_count,
                AVG(risk_score) AS average_risk_score
            FROM investigations
            WHERE {filter_clause}
            """,
            (alert_threshold, identity),
        ).fetchone()
        daily_trend = connection.execute(
            f"""
            SELECT
                date(created_at) AS day,
                COUNT(*) AS investigations,
                ROUND(AVG(risk_score), 1) AS average_risk_score
            FROM investigations
            WHERE {filter_clause} AND created_at >= ?
            GROUP BY date(created_at)
            ORDER BY day
            """,
            (identity, cutoff),
        ).fetchall()
        recent_activity = connection.execute(
            f"""
            SELECT id, created_at, scan_type, leak_count, risk_score
            FROM investigations
            WHERE {filter_clause}
            ORDER BY id DESC
            LIMIT 8
            """,
            (identity,),
        ).fetchall()
        recent_alerts = connection.execute(
            f"""
            SELECT id, created_at, scan_type, leak_count, risk_score
            FROM investigations
            WHERE {filter_clause} AND risk_score >= ?
            ORDER BY id DESC
            LIMIT 20
            """,
            (identity, alert_threshold),
        ).fetchall()
        category_rows = connection.execute(
            f"SELECT category_counts_json FROM investigations WHERE {filter_clause}",
            (identity,),
        ).fetchall()
        severity_rows = connection.execute(
            f"SELECT severity_counts_json FROM investigations WHERE {filter_clause}",
            (identity,),
        ).fetchall()

    categories: dict[str, int] = {}
    severities: dict[str, int] = {}
    for row in category_rows:
        for category, count in json.loads(row["category_counts_json"] or "{}").items():
            categories[category] = categories.get(category, 0) + count
    for row in severity_rows:
        for severity, count in json.loads(row["severity_counts_json"] or "{}").items():
            severities[severity] = severities.get(severity, 0) + count

    return {
        "metrics": dict(metrics),
        "daily_trend": [dict(row) for row in daily_trend],
        "recent_activity": [dict(row) for row in recent_activity],
        "recent_alerts": [dict(row) for row in recent_alerts],
        "category_counts": categories,
        "severity_counts": severities,
        "alert_threshold": alert_threshold,
    }


def clear_history(user_id: int, organization_id: int | None = None) -> None:
    with _connection() as connection:
        if organization_id is None:
            connection.execute(
                "DELETE FROM investigations WHERE user_id = ? AND organization_id IS NULL",
                (user_id,),
            )
        else:
            connection.execute(
                "DELETE FROM investigations WHERE organization_id = ?",
                (organization_id,),
            )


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
