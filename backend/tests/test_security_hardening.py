import hashlib
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from security_config import load_demo_account_password, load_jwt_secret


BACKEND_DIR = Path(__file__).resolve().parents[1]
BACKEND_DIRS = (BACKEND_DIR, BACKEND_DIR.parents[1] / "backend")
LEGACY_JWT_SECRET = "local-development-secret-change-before-deploying"
TEST_JWT_SECRET = hashlib.sha256(b"isolated PrivacyShield security test key").hexdigest()


class SecurityConfigurationTests(unittest.TestCase):
    def test_jwt_secret_is_required_in_development_test_and_production(self) -> None:
        for app_env in ("development", "test", "production"):
            with self.subTest(app_env=app_env), self.assertRaisesRegex(RuntimeError, "JWT_SECRET_KEY"):
                load_jwt_secret({"APP_ENV": app_env})

    def test_known_fallback_and_weak_secrets_are_rejected(self) -> None:
        with self.assertRaisesRegex(RuntimeError, "compromised"):
            load_jwt_secret({"JWT_SECRET_KEY": LEGACY_JWT_SECRET})
        with self.assertRaisesRegex(RuntimeError, "strong"):
            load_jwt_secret({"JWT_SECRET_KEY": "x" * 64})
        with self.assertRaisesRegex(RuntimeError, "strong"):
            load_jwt_secret({"JWT_SECRET_KEY": "short"})

    def test_demo_account_requires_explicit_nonproduction_opt_in(self) -> None:
        self.assertIsNone(load_demo_account_password({"APP_ENV": "production"}))
        self.assertIsNone(load_demo_account_password({
            "APP_ENV": "development",
            "ENABLE_DEMO_ACCOUNT": "false",
            "DEMO_ACCOUNT_PASSWORD": "",
        }))
        self.assertEqual(
            load_demo_account_password({
                "APP_ENV": "development",
                "ENABLE_DEMO_ACCOUNT": "true",
                "DEMO_ACCOUNT_PASSWORD": "Local-demo-password-123",
            }),
            "Local-demo-password-123",
        )
        with self.assertRaisesRegex(RuntimeError, "opt in"):
            load_demo_account_password({
                "APP_ENV": "development",
                "DEMO_ACCOUNT_PASSWORD": "Local-demo-password-123",
            })
        with self.assertRaisesRegex(RuntimeError, "only allowed"):
            load_demo_account_password({
                "APP_ENV": "production",
                "ENABLE_DEMO_ACCOUNT": "true",
                "DEMO_ACCOUNT_PASSWORD": "Local-demo-password-123",
            })


class BackendStartupSecurityTests(unittest.TestCase):
    def _run_python(self, backend_dir: Path, code: str, **environment: str) -> subprocess.CompletedProcess[str]:
        child_env = os.environ.copy()
        child_env.update({
            "APP_ENV": "production",
            "JWT_SECRET_KEY": TEST_JWT_SECRET,
        })
        child_env.pop("DEMO_ACCOUNT_PASSWORD", None)
        child_env.pop("ENABLE_DEMO_ACCOUNT", None)
        child_env.update(environment)
        return subprocess.run(
            [sys.executable, "-c", code],
            cwd=backend_dir,
            env=child_env,
            capture_output=True,
            text=True,
            check=False,
        )

    def test_both_backends_refuse_missing_and_known_fallback_jwt_secrets(self) -> None:
        for backend_dir in BACKEND_DIRS:
            with self.subTest(backend=backend_dir, secret="missing"):
                missing = self._run_python(
                    backend_dir,
                    "import app",
                    JWT_SECRET_KEY="",
                )
                self.assertNotEqual(missing.returncode, 0)
                self.assertIn("JWT_SECRET_KEY", missing.stderr)
            with self.subTest(backend=backend_dir, secret="known fallback"):
                fallback = self._run_python(
                    backend_dir,
                    "import app",
                    JWT_SECRET_KEY=LEGACY_JWT_SECRET,
                )
                self.assertNotEqual(fallback.returncode, 0)
                self.assertIn("compromised", fallback.stderr)

    def test_production_startup_does_not_create_or_preserve_demo_login(self) -> None:
        code = """
import os
from pathlib import Path
import app
import database

database.DATABASE_PATH = Path(os.environ["PRIVACYSHIELD_TEST_DB"])
database.initialize_database(app.PASSWORD_CONTEXT.hash("Existing-demo-password-123"))
app.startup()
user = database.get_user_by_email("investigator@cyber.io")
assert user is not None
assert not app.PASSWORD_CONTEXT.verify("Existing-demo-password-123", user["password_hash"])
"""
        for backend_dir in BACKEND_DIRS:
            with self.subTest(backend=backend_dir), tempfile.TemporaryDirectory() as temp_dir:
                result = self._run_python(
                    backend_dir,
                    code,
                    PRIVACYSHIELD_TEST_DB=str(Path(temp_dir) / "security-test.db"),
                )
                self.assertEqual(result.returncode, 0, result.stderr)

    def test_production_startup_does_not_seed_a_demo_account(self) -> None:
        code = """
import os
from pathlib import Path
import app
import database

database.DATABASE_PATH = Path(os.environ["PRIVACYSHIELD_TEST_DB"])
app.startup()
assert database.get_user_by_email("investigator@cyber.io") is None
"""
        for backend_dir in BACKEND_DIRS:
            with self.subTest(backend=backend_dir), tempfile.TemporaryDirectory() as temp_dir:
                result = self._run_python(
                    backend_dir,
                    code,
                    PRIVACYSHIELD_TEST_DB=str(Path(temp_dir) / "security-test.db"),
                )
                self.assertEqual(result.returncode, 0, result.stderr)


if __name__ == "__main__":
    unittest.main()
