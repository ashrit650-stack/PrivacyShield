import hashlib
import os
from collections.abc import Mapping


_BLOCKED_JWT_SECRET_HASHES = {
    "f4c9900194ed1717f202656147079c7923c967f781d66fc5cbd5fe70ebcecda1",
}
_MIN_JWT_SECRET_BYTES = 32


def load_jwt_secret(environ: Mapping[str, str] | None = None) -> str:
    values = os.environ if environ is None else environ
    secret = values.get("JWT_SECRET_KEY")
    if secret is None or not secret:
        raise RuntimeError("JWT_SECRET_KEY must be configured; no fallback is permitted.")
    if secret != secret.strip():
        raise RuntimeError("JWT_SECRET_KEY must not contain surrounding whitespace.")
    if len(secret.encode("utf-8")) < _MIN_JWT_SECRET_BYTES or len(set(secret)) < 16:
        raise RuntimeError("JWT_SECRET_KEY must be a strong, unique secret of at least 32 bytes.")
    if hashlib.sha256(secret.encode("utf-8")).hexdigest() in _BLOCKED_JWT_SECRET_HASHES:
        raise RuntimeError("JWT_SECRET_KEY matches a known compromised development secret.")
    return secret


def load_demo_account_password(environ: Mapping[str, str] | None = None) -> str | None:
    values = os.environ if environ is None else environ
    app_env = values.get("APP_ENV", "development").strip().lower()
    password = values.get("DEMO_ACCOUNT_PASSWORD")
    if password == "":
        password = None
    enabled = values.get("ENABLE_DEMO_ACCOUNT", "").strip().lower() == "true"
    if app_env not in {"development", "test"}:
        if password is not None or enabled:
            raise RuntimeError("Demo accounts are only allowed in development or test environments.")
        return None
    if password is None and not enabled:
        return None
    if not enabled or not password:
        raise RuntimeError(
            "Set ENABLE_DEMO_ACCOUNT=true and DEMO_ACCOUNT_PASSWORD to opt in to a local demo account."
        )
    if not 10 <= len(password.encode("utf-8")) <= 72:
        raise RuntimeError("DEMO_ACCOUNT_PASSWORD must be between 10 and 72 UTF-8 bytes.")
    return password
