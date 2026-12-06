import asyncio
import hashlib
import os
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from fastapi import HTTPException

os.environ["APP_ENV"] = "test"
os.environ["JWT_SECRET_KEY"] = hashlib.sha256(
    b"PrivacyShield isolated unit-test JWT signing key"
).hexdigest()

import app
import database


class PhaseThreeSaaSTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.original_database_path = database.DATABASE_PATH
        database.DATABASE_PATH = Path(self.temp_dir.name) / "phase3.db"
        database.initialize_database()
        self.owner = database.create_user("Workspace Owner", "owner@example.com", "owner-hash")
        self.member = database.create_user("Workspace Member", "member@example.com", "member-hash")

    def tearDown(self) -> None:
        database.DATABASE_PATH = self.original_database_path
        self.temp_dir.cleanup()

    def test_registration_login_and_logout_create_and_revoke_a_session(self) -> None:
        password = "Registration-password-123"
        registration = app.register(
            app.RegisterRequest(
                full_name="New Account",
                email=" New.Account@example.com ",
                password=password,
            )
        )
        self.assertEqual(registration["user"]["email"], "new.account@example.com")
        with self.assertRaises(HTTPException) as duplicate:
            app.register(
                app.RegisterRequest(
                    full_name="New Account",
                    email="new.account@example.com",
                    password=password,
                )
            )
        self.assertEqual(duplicate.exception.status_code, 409)

        with self.assertRaises(HTTPException) as bad_password:
            app.login(
                app.LoginRequest(
                    email="new.account@example.com",
                    password="incorrect-password",
                )
            )
        self.assertEqual(bad_password.exception.status_code, 401)

        login = app.login(
            app.LoginRequest(email="NEW.ACCOUNT@example.com", password=password)
        )
        payload = app.jwt.decode(
            login["access_token"],
            app.JWT_SECRET,
            algorithms=["HS256"],
        )
        user = database.get_user_by_id(int(payload["sub"]))
        self.assertTrue(database.is_auth_session_active(payload["jti"], user["id"]))
        app.logout({"id": user["id"], "token_jti": payload["jti"]})
        self.assertFalse(database.is_auth_session_active(payload["jti"], user["id"]))

    def test_sessions_and_password_reset_tokens_are_revocable_and_one_time(self) -> None:
        expiry = "2999-01-01T00:00:00+00:00"
        database.create_auth_session("session-id", self.owner["id"], expiry)
        self.assertTrue(database.is_auth_session_active("session-id", self.owner["id"]))
        self.assertTrue(database.revoke_auth_session("session-id", self.owner["id"]))
        self.assertFalse(database.is_auth_session_active("session-id", self.owner["id"]))

        reset_token = "one-time-reset-token"
        token_hash = hashlib.sha256(reset_token.encode()).hexdigest()
        database.create_password_reset_token(self.owner["id"], token_hash, expiry)
        updated_hash = "new-password-hash"
        self.assertEqual(database.consume_password_reset_token(token_hash, updated_hash), self.owner["id"])
        self.assertEqual(database.get_user_auth_by_id(self.owner["id"])["password_hash"], updated_hash)
        self.assertIsNone(database.consume_password_reset_token(token_hash, "replay-hash"))

    def test_disabling_reserved_demo_account_preserves_data_and_revokes_sessions(self) -> None:
        original_password = "Original-demo-password-123"
        database.initialize_database(app.PASSWORD_CONTEXT.hash(original_password))
        demo = database.get_user_by_email("investigator@cyber.io")
        database.save_investigation(demo["id"], "text", "kept-hash", 1, 25)
        database.create_auth_session(
            "demo-session",
            demo["id"],
            "2999-01-01T00:00:00+00:00",
        )

        self.assertTrue(database.disable_seeded_demo_account(app.PASSWORD_CONTEXT.hash("unavailable-random-password")))
        updated = database.get_user_auth_by_id(demo["id"])
        self.assertFalse(app.PASSWORD_CONTEXT.verify(original_password, updated["password_hash"]))
        self.assertFalse(database.is_auth_session_active("demo-session", demo["id"]))
        self.assertEqual(database.get_history(demo["id"])["items"][0]["target_hash"], "kept-hash")

    def test_totp_matches_rfc_vector_and_recovery_codes_are_one_time(self) -> None:
        secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
        self.assertEqual(app._totp_code(secret, 59), "287082")
        current_code = app._totp_code(secret)
        self.assertTrue(app._verify_totp(secret, current_code))
        self.assertFalse(app._verify_totp(secret, "000000"))

        recovery_hash = app._recovery_code_hash("ABCD-1234")
        settings = database.get_two_factor_settings(self.owner["id"])
        database.save_pending_two_factor_secret(
            self.owner["id"],
            app._encrypt_secret(secret),
        )
        self.assertTrue(database.enable_two_factor(self.owner["id"], [recovery_hash]))
        self.assertTrue(database.consume_recovery_code(self.owner["id"], recovery_hash))
        self.assertFalse(database.consume_recovery_code(self.owner["id"], recovery_hash))
        self.assertFalse(settings["enabled"])

    def test_organization_invitation_roles_and_data_are_isolated(self) -> None:
        organization = app.add_organization(
            app.OrganizationCreateRequest(name="Incident Response"),
            self.owner,
        )
        organization_id = organization["id"]
        invitation = app.invite_organization_member(
            organization_id,
            app.InvitationCreateRequest(email=self.member["email"], role="viewer"),
            self.owner,
        )
        accepted = app.accept_invitation(
            app.InvitationAcceptRequest(token=invitation["invitation_token"]),
            self.member,
        )
        self.assertEqual(accepted["role"], "viewer")
        self.assertEqual(
            database.get_organization_membership(organization_id, self.member["id"])["role"],
            "viewer",
        )
        with self.assertRaises(HTTPException) as second_accept:
            app.accept_invitation(
                app.InvitationAcceptRequest(token=invitation["invitation_token"]),
                self.member,
            )
        self.assertEqual(second_accept.exception.status_code, 400)
        with self.assertRaises(HTTPException) as role_denied:
            app.change_member_role(
                organization_id,
                self.owner["id"],
                app.MemberRoleRequest(role="member"),
                self.member,
            )
        self.assertEqual(role_denied.exception.status_code, 403)
        with self.assertRaises(HTTPException) as isolation:
            app._organization_context(
                {"id": self.member["id"] + 100, "email": "stranger@example.com"},
                organization_id,
            )
        self.assertEqual(isolation.exception.status_code, 404)
        with self.assertRaises(HTTPException) as viewer_scan:
            app._consume_scan_quota(self.member, organization_id, "text_scan")
        self.assertEqual(viewer_scan.exception.status_code, 403)

    def test_history_pagination_and_report_access_are_scoped(self) -> None:
        finding = {
            "type": "API key",
            "severity": "Critical",
            "file_name": "settings.py",
            "line_number": 4,
            "masked_value": "abcd…wxyz",
            "explanation": "A credential-like value was found.",
            "remediation": "Move the secret to a secret manager and rotate it.",
        }
        database.save_investigation(
            self.owner["id"],
            "text",
            "a" * 64,
            1,
            85,
            [finding],
        )
        database.save_investigation(self.owner["id"], "file", "b" * 64, 0, 0)
        page = app.history(self.owner, page=1, page_size=1)
        self.assertEqual(page["total"], 2)
        self.assertEqual(len(page["items"]), 1)
        self.assertTrue(page["items"][0]["can_delete"])
        report = app.json_report(page["items"][0]["id"], self.owner)
        self.assertEqual(report.body and report.status_code, 200)
        self.assertNotIn(b"raw-secret", report.body)

        with self.assertRaises(HTTPException) as not_found:
            app.json_report(page["items"][0]["id"], self.member)
        self.assertEqual(not_found.exception.status_code, 404)

        report_id = database.get_history(self.owner["id"], page=1, page_size=10)["items"][1]["id"]
        pdf = app.pdf_report(report_id, self.owner)
        self.assertEqual(pdf.media_type, "application/pdf")

    def test_monthly_usage_limit_is_enforced_atomically(self) -> None:
        self.assertEqual(database.consume_usage(self.owner["id"], None, "scan", 2), (True, 1))
        self.assertEqual(database.consume_usage(self.owner["id"], None, "scan", 2), (True, 2))
        self.assertEqual(database.consume_usage(self.owner["id"], None, "scan", 2), (False, 2))

    def test_authentication_rate_limit_is_scoped_and_does_not_store_raw_client_ip(self) -> None:
        async def send_login(client_host: str) -> tuple[int, dict[bytes, bytes]]:
            body_pending = True
            response_messages: list[dict[str, object]] = []

            async def receive() -> dict[str, object]:
                nonlocal body_pending
                if body_pending:
                    body_pending = False
                    return {"type": "http.request", "body": b"{}", "more_body": False}
                return {"type": "http.disconnect"}

            async def send(message: dict[str, object]) -> None:
                response_messages.append(message)

            scope = {
                "type": "http",
                "asgi": {"version": "3.0"},
                "http_version": "1.1",
                "method": "POST",
                "scheme": "http",
                "path": "/auth/login",
                "raw_path": b"/auth/login",
                "query_string": b"",
                "headers": [
                    (b"origin", b"http://localhost:5173"),
                    (b"content-type", b"application/json"),
                ],
                "client": (client_host, 43210),
                "server": ("testserver", 80),
            }
            await app.app(scope, receive, send)
            response_start = next(
                message for message in response_messages
                if message["type"] == "http.response.start"
            )
            return response_start["status"], dict(response_start["headers"])

        for _ in range(app.AUTH_RATE_LIMIT):
            status, headers = asyncio.run(send_login("203.0.113.10"))
            self.assertEqual(status, 422)
            self.assertEqual(headers[b"access-control-allow-origin"], b"http://localhost:5173")
        status, headers = asyncio.run(send_login("203.0.113.10"))
        self.assertEqual(status, 429)
        self.assertGreaterEqual(int(headers[b"retry-after"]), 1)
        self.assertEqual(headers[b"access-control-allow-origin"], b"http://localhost:5173")

        other_status, _ = asyncio.run(send_login("203.0.113.11"))
        self.assertEqual(other_status, 422)
        connection = sqlite3.connect(database.DATABASE_PATH)
        try:
            stored_keys = [
                row[0]
                for row in connection.execute(
                    "SELECT bucket_key FROM auth_rate_limit_buckets"
                )
            ]
        finally:
            connection.close()
        self.assertTrue(stored_keys)
        self.assertTrue(all(len(key) == 64 for key in stored_keys))
        self.assertNotIn("203.0.113.10", "".join(stored_keys))

    def test_existing_database_is_migrated_without_dropping_history(self) -> None:
        legacy_path = Path(self.temp_dir.name) / "legacy.db"
        database.DATABASE_PATH = legacy_path
        with sqlite3.connect(legacy_path) as connection:
            connection.execute(
                """
                CREATE TABLE users (
                    id INTEGER PRIMARY KEY,
                    full_name TEXT NOT NULL,
                    email TEXT UNIQUE NOT NULL,
                    password_hash TEXT NOT NULL,
                    created_at TEXT NOT NULL
                )
                """
            )
            connection.execute(
                "INSERT INTO users VALUES (1, 'Legacy User', 'legacy@example.com', 'hash', '2025-01-01T00:00:00+00:00')"
            )
            connection.execute(
                """
                CREATE TABLE investigations (
                    id INTEGER PRIMARY KEY,
                    created_at TEXT NOT NULL,
                    scan_type TEXT NOT NULL,
                    target_hash TEXT NOT NULL,
                    leak_count INTEGER NOT NULL,
                    risk_score INTEGER NOT NULL
                )
                """
            )
            connection.execute(
                "INSERT INTO investigations VALUES (1, '2025-01-02T00:00:00+00:00', 'text', 'digest', 2, 45)"
            )
        connection.close()

        database.initialize_database()
        history = database.get_history(1)
        self.assertEqual(history["total"], 1)
        self.assertEqual(history["items"][0]["target_hash"], "digest")
        self.assertEqual(database.get_subscription_usage(1)["plan"], "free")
        self.assertFalse(database.get_two_factor_settings(1)["enabled"])

    def test_two_factor_challenge_creates_one_revocable_session(self) -> None:
        password = "A-secure-Password-123"
        user = database.create_user(
            "MFA User",
            "mfa@example.com",
            app.PASSWORD_CONTEXT.hash(password),
        )
        secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
        database.save_pending_two_factor_secret(user["id"], app._encrypt_secret(secret))
        self.assertTrue(database.enable_two_factor(user["id"], []))

        challenge = app.login(app.LoginRequest(email=user["email"], password=password))
        self.assertTrue(challenge["requires_two_factor"])
        session = app.complete_two_factor_login(
            app.TwoFactorLoginRequest(
                challenge_token=challenge["challenge_token"],
                code=app._totp_code(secret),
            )
        )
        payload = app.jwt.decode(session["access_token"], app.JWT_SECRET, algorithms=["HS256"])
        self.assertTrue(database.is_auth_session_active(payload["jti"], user["id"]))
        with self.assertRaises(HTTPException) as replay:
            app.complete_two_factor_login(
                app.TwoFactorLoginRequest(
                    challenge_token=challenge["challenge_token"],
                    code=app._totp_code(secret),
                )
            )
        self.assertEqual(replay.exception.status_code, 401)

    def test_password_reset_does_not_return_token_and_revokes_sessions(self) -> None:
        password = "A-secure-Password-123"
        user = database.create_user(
            "Reset User",
            "reset@example.com",
            app.PASSWORD_CONTEXT.hash(password),
        )
        database.create_auth_session(
            "reset-session",
            user["id"],
            "2999-01-01T00:00:00+00:00",
        )
        with patch.dict(os.environ, {"SMTP_HOST": "smtp.example.test", "SMTP_FROM": "noreply@example.test"}):
            with patch.object(app, "_send_password_reset") as send_email:
                response = app.request_password_reset(
                    app.ForgotPasswordRequest(email=user["email"])
                )
                reset_token = send_email.call_args.args[1]
                self.assertNotIn(reset_token, repr(response))
                app.reset_password(
                    app.ResetPasswordRequest(
                        token=reset_token,
                        new_password="Another-secure-Password-456",
                    )
                )

        updated_user = database.get_user_auth_by_id(user["id"])
        self.assertTrue(app.PASSWORD_CONTEXT.verify("Another-secure-Password-456", updated_user["password_hash"]))
        self.assertFalse(database.is_auth_session_active("reset-session", user["id"]))


if __name__ == "__main__":
    unittest.main()
