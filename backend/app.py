import base64
import hashlib
import hmac
import os
import re
import secrets
import sqlite3
import smtplib
import struct
import time
from email.message import EmailMessage
from datetime import datetime, timedelta, timezone
from typing import Annotated, Any
from urllib.parse import quote

import jwt
from cryptography.fernet import Fernet, InvalidToken
from fastapi import Depends, FastAPI, File, HTTPException, Query, Request, UploadFile
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, StreamingResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from passlib.context import CryptContext
from pydantic import BaseModel, Field

import database
from security_config import load_demo_account_password, load_jwt_secret
from database import (
    clear_history,
    create_alias,
    delete_alias,
    delete_user_data,
    find_alias,
    get_dashboard_summary,
    get_investigation,
    get_aliases,
    get_history,
    get_organization,
    get_organization_membership,
    get_subscription_usage,
    get_settings,
    initialize_database,
    list_organizations,
    list_organization_members,
    delete_investigation,
    create_organization,
    create_organization_invitation,
    accept_organization_invitation,
    update_organization_member_role,
    remove_organization_member,
    delete_organization,
    set_subscription_plan,
    consume_usage,
    save_investigation,
    update_account_settings,
)
from scanner import (
    calculate_email_risk,
    check_breach_database,
    check_password_k_anonymity,
    generate_threat_insights,
    hash_identifier,
    remediation_recommendations,
    is_supported_scan_file,
    safe_file_name,
    scan_text_for_leaks,
    SUPPORTED_FILE_EXTENSIONS,
    search_live_breaches,
    search_public_github,
)


MAX_SCAN_BYTES = 1_000_000
ALLOWED_FILE_EXTENSIONS = SUPPORTED_FILE_EXTENSIONS
EMAIL_PATTERN = re.compile(r"^[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}$", re.I)
TOKEN_TTL = timedelta(hours=8)
RESET_TOKEN_TTL = timedelta(minutes=30)
TWO_FACTOR_CHALLENGE_TTL = timedelta(minutes=5)
AUTH_RATE_LIMIT = 10
AUTH_RATE_WINDOW_SECONDS = 60
AUTH_RATE_LIMITED_PATHS = {
    "/auth/register",
    "/auth/login",
    "/auth/login/two-factor",
    "/auth/password/forgot",
    "/auth/password/reset",
    "/auth/two-factor/enable",
    "/auth/two-factor/disable",
}
JWT_SECRET = load_jwt_secret()
ENCRYPTION_KEY = base64.urlsafe_b64encode(
    hashlib.sha256(f"{JWT_SECRET}:user-settings".encode("utf-8")).digest()
)
SETTINGS_CIPHER = Fernet(ENCRYPTION_KEY)
PASSWORD_CONTEXT = CryptContext(schemes=["bcrypt"], deprecated="auto")
BEARER = HTTPBearer(auto_error=False)
CORS_ORIGINS = [
    origin.strip()
    for origin in os.getenv(
        "CORS_ALLOWED_ORIGINS",
        "http://localhost:5173,http://127.0.0.1:5173",
    ).split(",")
    if origin.strip()
]

app = FastAPI(
    title="Personal Data Leakage Investigator",
    description="Privacy-conscious PII and exposure scanning for data you are authorized to assess.",
    version="1.0.0",
)

def _auth_rate_limit_response(request: Request) -> JSONResponse | None:
    if request.method != "POST" or request.url.path not in AUTH_RATE_LIMITED_PATHS:
        return None
    client_host = request.client.host if request.client else "unknown"
    bucket_key = hmac.new(
        JWT_SECRET.encode("utf-8"),
        f"{request.url.path}\0{client_host}".encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    allowed, retry_after = database.consume_auth_rate_limit(
        bucket_key,
        AUTH_RATE_LIMIT,
        AUTH_RATE_WINDOW_SECONDS,
    )
    if allowed:
        return None
    return JSONResponse(
        status_code=429,
        content={"detail": "Too many authentication attempts. Try again shortly."},
        headers={"Retry-After": str(retry_after)},
    )


@app.middleware("http")
async def enforce_auth_rate_limit(request: Request, call_next: Any) -> Any:
    limited_response = _auth_rate_limit_response(request)
    if limited_response is not None:
        return limited_response
    return await call_next(request)


app.add_middleware(
    CORSMiddleware,
    allow_origins=CORS_ORIGINS,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "DELETE"],
    allow_headers=["Authorization", "Content-Type", "X-Organization-ID"],
)


class RegisterRequest(BaseModel):
    full_name: str = Field(min_length=2, max_length=100)
    email: str = Field(min_length=3, max_length=254)
    password: str = Field(min_length=10, max_length=72)


class LoginRequest(BaseModel):
    email: str = Field(min_length=3, max_length=254)
    password: str = Field(min_length=1, max_length=72)


class TwoFactorLoginRequest(BaseModel):
    challenge_token: str = Field(min_length=1, max_length=2048)
    code: str = Field(min_length=6, max_length=32)


class TwoFactorCodeRequest(BaseModel):
    code: str = Field(min_length=6, max_length=32)


class ForgotPasswordRequest(BaseModel):
    email: str = Field(min_length=3, max_length=254)


class ResetPasswordRequest(BaseModel):
    token: str = Field(min_length=20, max_length=256)
    new_password: str = Field(min_length=10, max_length=72)


class TwoFactorDisableRequest(BaseModel):
    current_password: str = Field(min_length=1, max_length=72)
    code: str = Field(min_length=6, max_length=32)


class OrganizationCreateRequest(BaseModel):
    name: str = Field(min_length=2, max_length=100)


class InvitationCreateRequest(BaseModel):
    email: str = Field(min_length=3, max_length=254)
    role: str = Field(pattern="^(admin|member|viewer)$")


class InvitationAcceptRequest(BaseModel):
    token: str = Field(min_length=20, max_length=256)


class MemberRoleRequest(BaseModel):
    role: str = Field(pattern="^(admin|member|viewer)$")


class SubscriptionChangeRequest(BaseModel):
    plan: str = Field(pattern="^(free|pro|business)$")


class TextScanRequest(BaseModel):
    content: str = Field(max_length=MAX_SCAN_BYTES)
    file_name: str = Field(default="pasted-input.txt", max_length=255)


class EmailCheckRequest(BaseModel):
    email: str = Field(max_length=254)
    consent_to_github: bool = False
    consent_to_hibp: bool = False


class PasswordCheckRequest(BaseModel):
    password: str = Field(min_length=1, max_length=1024)


class SettingsUpdateRequest(BaseModel):
    full_name: str | None = Field(default=None, min_length=2, max_length=100)
    current_password: str | None = Field(default=None, max_length=72)
    new_password: str | None = Field(default=None, min_length=10, max_length=72)
    hibp_api_key: str | None = Field(default=None, max_length=500)
    github_token: str | None = Field(default=None, max_length=500)
    risk_threshold: int | None = Field(default=None, ge=0, le=100)
    strict_masking: bool | None = None
    auto_save_history: bool | None = None


class AliasCreateRequest(BaseModel):
    label: str = Field(min_length=1, max_length=60)
    base_email: str = Field(min_length=3, max_length=254)


@app.exception_handler(RequestValidationError)
async def sanitized_validation_error(_request: Request, error: RequestValidationError) -> JSONResponse:
    details = [
        {"loc": item["loc"], "msg": item["msg"], "type": item["type"]}
        for item in error.errors()
    ]
    return JSONResponse(status_code=422, content={"detail": details})


def _public_user(user: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": user["id"],
        "full_name": user["full_name"],
        "email": user["email"],
        "created_at": user["created_at"],
    }


def _issue_token(user: dict[str, Any]) -> dict[str, Any]:
    expires_at = datetime.now(timezone.utc) + TOKEN_TTL
    jti = secrets.token_urlsafe(24)
    token = jwt.encode(
        {"sub": str(user["id"]), "exp": expires_at, "jti": jti, "purpose": "session"},
        JWT_SECRET,
        algorithm="HS256",
    )
    database.create_auth_session(jti, user["id"], expires_at.isoformat(timespec="seconds"))
    return {
        "access_token": token,
        "token_type": "bearer",
        "expires_in": int(TOKEN_TTL.total_seconds()),
        "user": _public_user(user),
    }


def get_current_user(
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(BEARER)],
) -> dict[str, Any]:
    unauthorized = HTTPException(
        status_code=401,
        detail="Authentication required.",
        headers={"WWW-Authenticate": "Bearer"},
    )
    if credentials is None:
        raise unauthorized
    try:
        payload = jwt.decode(credentials.credentials, JWT_SECRET, algorithms=["HS256"])
        user_id = int(payload["sub"])
        jti = payload["jti"]
        if payload.get("purpose") != "session" or not isinstance(jti, str):
            raise ValueError("Invalid session token.")
    except (jwt.InvalidTokenError, KeyError, TypeError, ValueError):
        raise unauthorized
    if not database.is_auth_session_active(jti, user_id):
        raise unauthorized
    user = database.get_user_auth_by_id(user_id)
    if user is None:
        raise unauthorized
    user["token_jti"] = jti
    return user


CurrentUser = Annotated[dict[str, Any], Depends(get_current_user)]


def _totp_code(secret: str, timestamp: float | None = None) -> str:
    counter = int((timestamp if timestamp is not None else time.time()) // 30)
    key = base64.b32decode(secret.upper() + "=" * ((8 - len(secret) % 8) % 8))
    digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    value = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF
    return f"{value % 1_000_000:06d}"


def _verify_totp(secret: str, supplied_code: str) -> bool:
    code = supplied_code.strip().replace(" ", "")
    if not re.fullmatch(r"\d{6}", code):
        return False
    now = time.time()
    return any(
        hmac.compare_digest(_totp_code(secret, now + offset * 30), code)
        for offset in (-1, 0, 1)
    )


def _recovery_code_hash(code: str) -> str:
    normalized = code.replace("-", "").strip().upper()
    return hashlib.sha256(normalized.encode("utf-8")).hexdigest()


def _verify_two_factor_code(user_id: int, code: str) -> bool:
    two_factor = database.get_two_factor_settings(user_id)
    if not two_factor["enabled"] or not two_factor["secret_encrypted"]:
        return False
    secret = _decrypt_secret(two_factor["secret_encrypted"])
    if secret and _verify_totp(secret, code):
        return True
    return database.consume_recovery_code(user_id, _recovery_code_hash(code))


def _organization_context(
    user: dict[str, Any],
    organization_id: int | None,
) -> dict[str, Any] | None:
    if organization_id is None:
        return None
    membership = get_organization_membership(organization_id, user["id"])
    if membership is None:
        raise HTTPException(status_code=404, detail="Organization not found.")
    return membership


def _require_organization_admin(membership: dict[str, Any] | None) -> None:
    if membership is None or membership["role"] != "admin":
        raise HTTPException(status_code=403, detail="Organization admin access is required.")


def _consume_scan_quota(
    user: dict[str, Any],
    organization_id: int | None,
    event_type: str,
) -> None:
    membership = _organization_context(user, organization_id)
    if membership and membership["role"] == "viewer":
        raise HTTPException(status_code=403, detail="Viewer role cannot run investigations.")
    plan = membership["plan"] if membership else database.get_subscription_usage(user["id"])["plan"]
    limits = {"free": 25, "pro": 500, "business": 5000}
    allowed, used = consume_usage(
        user["id"],
        organization_id,
        event_type,
        limits.get(plan, limits["free"]),
    )
    if not allowed:
        raise HTTPException(
            status_code=429,
            detail=f"Monthly investigation limit reached ({used} scans). Review plan and usage to continue.",
        )


def _encrypt_secret(value: str) -> str:
    return SETTINGS_CIPHER.encrypt(value.encode("utf-8")).decode("ascii")


def _decrypt_secret(value: str | None) -> str | None:
    if not value:
        return None
    try:
        return SETTINGS_CIPHER.decrypt(value.encode("ascii")).decode("utf-8")
    except (InvalidToken, UnicodeDecodeError):
        raise HTTPException(
            status_code=500,
            detail="Saved integration key cannot be decrypted; save it again in Settings.",
        )


def _settings_response(user: dict[str, Any], settings: dict[str, Any]) -> dict[str, Any]:
    return {
        "full_name": user["full_name"],
        "email": user["email"],
        "hibp_api_key_configured": bool(settings["hibp_api_key_encrypted"]),
        "github_token_configured": bool(settings["github_token_encrypted"]),
        "risk_threshold": settings["risk_threshold"],
        "strict_masking": settings["strict_masking"],
        "auto_save_history": settings["auto_save_history"],
        "two_factor_enabled": database.get_two_factor_settings(user["id"])["enabled"],
    }


def _save_scan_if_enabled(
    user: dict[str, Any],
    settings: dict[str, Any],
    scan_type: str,
    target_hash: str,
    count: int,
    risk_score: int,
    findings: list[dict[str, Any]] | None = None,
    organization_id: int | None = None,
) -> None:
    if settings["auto_save_history"]:
        save_investigation(
            user["id"],
            scan_type,
            target_hash,
            count,
            risk_score,
            findings,
            organization_id,
        )


def _takedown_requests(breaches: list[dict[str, Any]]) -> list[dict[str, str]]:
    notices = []
    seen = set()
    for breach in breaches:
        platform = breach.get("platform_name") or breach.get("source") or "the service"
        domain = breach.get("domain") or ""
        key = (platform, domain)
        if key in seen:
            continue
        seen.add(key)
        contact = breach.get("dpo_email") or "Please use the service's official privacy contact form."
        notices.append({
            "platform_name": platform,
            "domain": domain,
            "to": contact,
            "subject": f"Personal data access and deletion request — {platform}",
            "body": (
                f"To: {contact}\n"
                f"Subject: Personal data access and deletion request — {platform}\n\n"
                "Hello Privacy / Data Protection Officer,\n\n"
                "I am contacting you about a possible exposure associated with my account on "
                f"{platform} ({domain}). Please confirm whether my personal data was involved, "
                "provide the categories and source of any data held about me, and explain the "
                "containment steps taken.\n\n"
                "Where applicable, please treat this as a request to exercise my rights under "
                "the GDPR and/or India's Digital Personal Data Protection Act, 2023, including "
                "a request to erase personal data that is no longer required and to restrict "
                "unnecessary processing. Please let me know what identity verification is required.\n\n"
                "Account email: [insert the affected account email]\n"
                "Incident / reference: [insert incident details, if known]\n\n"
                "Please acknowledge this request and respond within the applicable statutory timeframe.\n\n"
                "Regards,\n[Your name]\n\n"
                "This is a sample notice, not legal advice. Verify the official privacy contact "
                "and applicable rights before sending."
            ),
        })
    return notices


@app.on_event("startup")
def startup() -> None:
    demo_password = load_demo_account_password()
    initialize_database(PASSWORD_CONTEXT.hash(demo_password) if demo_password else None)
    if not demo_password:
        database.disable_seeded_demo_account(
            PASSWORD_CONTEXT.hash(secrets.token_urlsafe(32))
        )


@app.get("/")
def health_check() -> dict[str, str]:
    return {"status": "online"}


@app.get("/dashboard/summary")
def dashboard_summary(
    user: CurrentUser,
    organization_id: int | None = None,
) -> dict[str, Any]:
    settings = get_settings(user["id"])
    membership = _organization_context(user, organization_id)
    return get_dashboard_summary(
        user["id"],
        settings["risk_threshold"],
        organization_id if membership else None,
    )


@app.post("/auth/register", status_code=201)
def register(request: RegisterRequest) -> dict[str, Any]:
    full_name = request.full_name.strip()
    email = request.email.strip().lower()
    if len(full_name) < 2 or not EMAIL_PATTERN.fullmatch(email):
        raise HTTPException(status_code=422, detail="Enter a valid name and email address.")
    if len(request.password.encode("utf-8")) > 72:
        raise HTTPException(status_code=422, detail="Password must be at most 72 UTF-8 bytes.")
    password_hash = PASSWORD_CONTEXT.hash(request.password)
    try:
        user = database.create_user(full_name, email, password_hash)
    except sqlite3.IntegrityError:
        raise HTTPException(status_code=409, detail="An account with that email already exists.")
    return _issue_token(user)


@app.post("/auth/login")
def login(request: LoginRequest) -> dict[str, Any]:
    email = request.email.strip().lower()
    user = database.get_user_by_email(email) if EMAIL_PATTERN.fullmatch(email) else None
    if user is None or not PASSWORD_CONTEXT.verify(request.password, user["password_hash"]):
        raise HTTPException(status_code=401, detail="Email or password is incorrect.")
    two_factor = database.get_two_factor_settings(user["id"])
    if two_factor["enabled"]:
        expires_at = datetime.now(timezone.utc) + TWO_FACTOR_CHALLENGE_TTL
        challenge_id = secrets.token_urlsafe(24)
        database.create_auth_challenge(
            challenge_id,
            user["id"],
            expires_at.isoformat(timespec="seconds"),
        )
        challenge = jwt.encode(
            {
                "sub": str(user["id"]),
                "exp": expires_at,
                "jti": challenge_id,
                "purpose": "two_factor_challenge",
            },
            JWT_SECRET,
            algorithm="HS256",
        )
        return {
            "requires_two_factor": True,
            "challenge_token": challenge,
            "expires_in": int(TWO_FACTOR_CHALLENGE_TTL.total_seconds()),
        }
    return _issue_token(user)


@app.post("/auth/login/two-factor")
def complete_two_factor_login(request: TwoFactorLoginRequest) -> dict[str, Any]:
    unauthorized = HTTPException(status_code=401, detail="Authentication code is invalid or expired.")
    try:
        payload = jwt.decode(request.challenge_token, JWT_SECRET, algorithms=["HS256"])
        if payload.get("purpose") != "two_factor_challenge":
            raise ValueError("Invalid challenge.")
        user_id = int(payload["sub"])
        challenge_id = payload["jti"]
    except (jwt.InvalidTokenError, KeyError, TypeError, ValueError):
        raise unauthorized
    user = database.get_user_by_id(user_id)
    if user is None or not _verify_two_factor_code(user_id, request.code):
        raise unauthorized
    if not database.consume_auth_challenge(challenge_id, user_id):
        raise unauthorized
    return _issue_token(user)


def _send_password_reset(email: str, token: str) -> None:
    host = os.getenv("SMTP_HOST")
    sender = os.getenv("SMTP_FROM")
    if not host or not sender:
        raise HTTPException(
            status_code=503,
            detail="Password reset email is unavailable until SMTP_HOST and SMTP_FROM are configured.",
        )
    port = int(os.getenv("SMTP_PORT", "587"))
    reset_url = f"{os.getenv('PUBLIC_APP_URL', 'http://localhost:5173')}?reset_token={quote(token)}"
    message = EmailMessage()
    message["Subject"] = "PrivacyShield password reset"
    message["From"] = sender
    message["To"] = email
    message.set_content(
        "A password reset was requested for your PrivacyShield account. "
        f"Use this one-time link within 30 minutes: {reset_url}\n"
        "If you did not request this, you can ignore this message."
    )
    username = os.getenv("SMTP_USERNAME")
    password = os.getenv("SMTP_PASSWORD")
    try:
        if os.getenv("SMTP_USE_SSL", "").lower() == "true":
            with smtplib.SMTP_SSL(host, port, timeout=10) as smtp:
                if username and password:
                    smtp.login(username, password)
                smtp.send_message(message)
        else:
            with smtplib.SMTP(host, port, timeout=10) as smtp:
                smtp.starttls()
                if username and password:
                    smtp.login(username, password)
                smtp.send_message(message)
    except (OSError, smtplib.SMTPException) as error:
        raise HTTPException(
            status_code=503,
            detail="Password reset email could not be sent. Check the configured SMTP service.",
        ) from error


@app.post("/auth/password/forgot", status_code=202)
def request_password_reset(request: ForgotPasswordRequest) -> dict[str, str]:
    email = request.email.strip().lower()
    if not EMAIL_PATTERN.fullmatch(email):
        raise HTTPException(status_code=422, detail="Enter a valid email address.")
    if not os.getenv("SMTP_HOST") or not os.getenv("SMTP_FROM"):
        raise HTTPException(
            status_code=503,
            detail="Password reset email is unavailable until SMTP_HOST and SMTP_FROM are configured.",
        )
    user = database.get_user_by_email(email)
    if user:
        token = secrets.token_urlsafe(32)
        expires_at = datetime.now(timezone.utc) + RESET_TOKEN_TTL
        database.create_password_reset_token(
            user["id"],
            hashlib.sha256(token.encode("utf-8")).hexdigest(),
            expires_at.isoformat(timespec="seconds"),
        )
        _send_password_reset(email, token)
    return {"message": "If the account exists, password reset instructions have been sent."}


@app.post("/auth/password/reset")
def reset_password(request: ResetPasswordRequest) -> dict[str, str]:
    if len(request.new_password.encode("utf-8")) > 72:
        raise HTTPException(status_code=422, detail="Password must be at most 72 UTF-8 bytes.")
    user_id = database.consume_password_reset_token(
        hashlib.sha256(request.token.encode("utf-8")).hexdigest(),
        PASSWORD_CONTEXT.hash(request.new_password),
    )
    if user_id is None:
        raise HTTPException(status_code=400, detail="Reset token is invalid or expired.")
    return {"message": "Password updated. Sign in with your new password."}


@app.post("/auth/logout", status_code=204)
def logout(user: CurrentUser) -> None:
    database.revoke_auth_session(user["token_jti"], user["id"])


@app.get("/auth/sessions")
def active_sessions(user: CurrentUser) -> list[dict[str, Any]]:
    return [
        {**session, "current": session["jti"] == user["token_jti"]}
        for session in database.get_auth_sessions(user["id"])
    ]


@app.delete("/auth/sessions/{jti}", status_code=204)
def revoke_session(jti: str, user: CurrentUser) -> None:
    if not database.revoke_auth_session(jti, user["id"]):
        raise HTTPException(status_code=404, detail="Session not found.")


@app.post("/auth/two-factor/setup")
def setup_two_factor(user: CurrentUser) -> dict[str, str]:
    current = database.get_two_factor_settings(user["id"])
    if current["enabled"]:
        raise HTTPException(status_code=409, detail="Two-factor authentication is already enabled.")
    secret = base64.b32encode(secrets.token_bytes(20)).decode("ascii").rstrip("=")
    database.save_pending_two_factor_secret(user["id"], _encrypt_secret(secret))
    label = quote(user["email"])
    issuer = quote("PrivacyShield")
    return {
        "secret": secret,
        "otpauth_uri": f"otpauth://totp/{issuer}:{label}?secret={secret}&issuer={issuer}&algorithm=SHA1&digits=6&period=30",
    }


@app.post("/auth/two-factor/enable")
def enable_two_factor(request: TwoFactorCodeRequest, user: CurrentUser) -> dict[str, Any]:
    settings = database.get_two_factor_settings(user["id"])
    secret = _decrypt_secret(settings["secret_encrypted"])
    if not secret or settings["enabled"] or not _verify_totp(secret, request.code):
        raise HTTPException(status_code=400, detail="Enter a valid authenticator code to enable two-factor authentication.")
    recovery_codes = [secrets.token_hex(10).upper() for _ in range(10)]
    hashes = [_recovery_code_hash(code) for code in recovery_codes]
    if not database.enable_two_factor(user["id"], hashes):
        raise HTTPException(status_code=409, detail="Two-factor setup is no longer pending.")
    return {
        "enabled": True,
        "recovery_codes": [
            "-".join(code[index:index + 4] for index in range(0, len(code), 4))
            for code in recovery_codes
        ],
    }


@app.post("/auth/two-factor/disable")
def disable_two_factor(request: TwoFactorDisableRequest, user: CurrentUser) -> dict[str, bool]:
    if not PASSWORD_CONTEXT.verify(request.current_password, user["password_hash"]):
        raise HTTPException(status_code=401, detail="Current password is incorrect.")
    if not _verify_two_factor_code(user["id"], request.code):
        raise HTTPException(status_code=401, detail="Authenticator or recovery code is invalid.")
    database.disable_two_factor(user["id"])
    return {"enabled": False}


@app.get("/auth/two-factor/status")
def two_factor_status(user: CurrentUser) -> dict[str, bool]:
    return {"enabled": database.get_two_factor_settings(user["id"])["enabled"]}


@app.get("/auth/me")
def who_am_i(user: CurrentUser) -> dict[str, Any]:
    return _public_user(user)


@app.get("/organizations")
def organizations(user: CurrentUser) -> list[dict[str, Any]]:
    return list_organizations(user["id"])


@app.post("/organizations", status_code=201)
def add_organization(request: OrganizationCreateRequest, user: CurrentUser) -> dict[str, Any]:
    name = request.name.strip()
    if len(name) < 2:
        raise HTTPException(status_code=422, detail="Organization name must contain at least 2 characters.")
    return create_organization(user["id"], name)


@app.get("/organizations/{organization_id}/members")
def organization_members(
    organization_id: int,
    user: CurrentUser,
) -> list[dict[str, Any]]:
    _organization_context(user, organization_id)
    return list_organization_members(organization_id)


@app.post("/organizations/{organization_id}/invitations", status_code=201)
def invite_organization_member(
    organization_id: int,
    request: InvitationCreateRequest,
    user: CurrentUser,
) -> dict[str, Any]:
    membership = _organization_context(user, organization_id)
    _require_organization_admin(membership)
    email = request.email.strip().lower()
    if not EMAIL_PATTERN.fullmatch(email):
        raise HTTPException(status_code=422, detail="Enter a valid email address.")
    if any(member["email"].lower() == email for member in list_organization_members(organization_id)):
        raise HTTPException(status_code=409, detail="That user is already a member.")
    raw_token = secrets.token_urlsafe(32)
    expires_at = datetime.now(timezone.utc) + timedelta(days=7)
    invitation = create_organization_invitation(
        organization_id,
        email,
        request.role,
        hashlib.sha256(raw_token.encode("utf-8")).hexdigest(),
        user["id"],
        expires_at.isoformat(timespec="seconds"),
    )
    return {
        **invitation,
        "invitation_token": raw_token,
        "delivery": "copy_and_share_once",
    }


@app.post("/organizations/invitations/accept")
def accept_invitation(request: InvitationAcceptRequest, user: CurrentUser) -> dict[str, Any]:
    organization = accept_organization_invitation(
        hashlib.sha256(request.token.encode("utf-8")).hexdigest(),
        user["id"],
        user["email"],
    )
    if organization is None:
        raise HTTPException(status_code=400, detail="Invitation is invalid, expired, or belongs to another account.")
    return organization


@app.put("/organizations/{organization_id}/members/{member_user_id}")
def change_member_role(
    organization_id: int,
    member_user_id: int,
    request: MemberRoleRequest,
    user: CurrentUser,
) -> dict[str, str]:
    membership = _organization_context(user, organization_id)
    _require_organization_admin(membership)
    if not update_organization_member_role(organization_id, member_user_id, request.role):
        raise HTTPException(status_code=409, detail="Role cannot be changed for this member.")
    return {"status": "updated"}


@app.delete("/organizations/{organization_id}/members/{member_user_id}", status_code=204)
def remove_organization_member_route(
    organization_id: int,
    member_user_id: int,
    user: CurrentUser,
) -> None:
    membership = _organization_context(user, organization_id)
    _require_organization_admin(membership)
    if not remove_organization_member(organization_id, member_user_id):
        raise HTTPException(status_code=409, detail="This member cannot be removed.")


@app.delete("/organizations/{organization_id}", status_code=204)
def remove_organization(organization_id: int, user: CurrentUser) -> None:
    organization = get_organization(organization_id)
    if organization is None or organization["owner_user_id"] != user["id"]:
        raise HTTPException(status_code=404, detail="Organization not found.")
    if not delete_organization(organization_id, user["id"]):
        raise HTTPException(status_code=409, detail="Organization could not be deleted.")


@app.get("/billing/usage")
def billing_usage(user: CurrentUser, organization_id: int | None = None) -> dict[str, Any]:
    membership = _organization_context(user, organization_id)
    usage = get_subscription_usage(user["id"], organization_id if membership else None)
    limits = {"free": 25, "pro": 500, "business": 5000}
    return {
        **usage,
        "monthly_limit": limits.get(usage["plan"], limits["free"]),
        "remaining": max(0, limits.get(usage["plan"], limits["free"]) - usage["used"]),
        "billing_provider": "not_configured",
        "paid_upgrades_available": False,
    }


@app.put("/billing/plan")
def change_plan(
    request: SubscriptionChangeRequest,
    user: CurrentUser,
    organization_id: int | None = None,
) -> dict[str, str]:
    membership = _organization_context(user, organization_id)
    if membership:
        _require_organization_admin(membership)
    if request.plan != "free":
        raise HTTPException(
            status_code=503,
            detail="Paid plans are unavailable until a billing provider integration and credentials are configured.",
        )
    set_subscription_plan(
        user["id"],
        organization_id if membership else None,
        "free",
        "free",
    )
    return {"plan": "free", "subscription_status": "free"}


@app.get("/billing/status")
def billing_status(user: CurrentUser) -> dict[str, Any]:
    del user
    return {
        "provider": os.getenv("BILLING_PROVIDER") or None,
        "configured": False,
        "paid_upgrades_available": False,
        "message": "No payment provider is integrated; paid subscriptions are disabled.",
    }


@app.post("/investigate/email")
def investigate_email(
    request: EmailCheckRequest,
    user: CurrentUser,
    organization_id: int | None = None,
) -> dict[str, Any]:
    email = request.email.strip()
    if not EMAIL_PATTERN.fullmatch(email):
        raise HTTPException(status_code=422, detail="Enter a valid email address.")

    _consume_scan_quota(user, organization_id, "email_investigation")
    settings = get_settings(user["id"])
    breaches = check_breach_database(email)
    hibp_key = _decrypt_secret(settings["hibp_api_key_encrypted"])
    hibp_status = "not_configured" if not hibp_key else "skipped"
    if hibp_key and request.consent_to_hibp:
        hibp_result = search_live_breaches(email, hibp_key)
        hibp_status = hibp_result["status"]
        known = {
            (item.get("domain", "").lower(), item.get("breach_date", ""))
            for item in breaches
        }
        breaches.extend(
            item for item in hibp_result["breaches"]
            if (item.get("domain", "").lower(), item.get("breach_date", "")) not in known
        )

    github_result = {"status": "skipped", "results": []}
    if request.consent_to_github:
        github_token = _decrypt_secret(settings["github_token_encrypted"])
        github_result = search_public_github(email, github_token)
    mentions = github_result["results"]
    risk_score = calculate_email_risk(breaches, len(mentions))
    alias = find_alias(user["id"], email)
    result = {
        "queried_hash": hash_identifier(email),
        "risk_score": risk_score,
        "breach_count": len(breaches),
        "breaches": breaches,
        "public_exposures": mentions,
        "github_status": github_result["status"],
        "hibp_status": hibp_status,
        "threat_insights": generate_threat_insights(breaches),
        "recommendations": remediation_recommendations(breaches, len(mentions)),
        "takedown_requests": _takedown_requests(breaches),
        "alias_attribution": (
            {"label": alias["label"], "matched": True} if alias else None
        ),
        "risk_threshold": settings["risk_threshold"],
        "is_alert": risk_score >= settings["risk_threshold"],
    }
    _save_scan_if_enabled(
        user, settings, "email", result["queried_hash"],
        len(breaches) + len(mentions), risk_score, organization_id=organization_id,
    )
    return result


@app.post("/investigate/password")
def investigate_password(
    request: PasswordCheckRequest,
    user: CurrentUser,
    organization_id: int | None = None,
) -> dict[str, Any]:
    if len(request.password.encode("utf-8")) > 4096:
        raise HTTPException(status_code=413, detail="Password exceeds the supported length.")
    _consume_scan_quota(user, organization_id, "password_check")
    return check_password_k_anonymity(request.password)


@app.post("/scan/text")
def scan_text(
    request: TextScanRequest,
    user: CurrentUser,
    organization_id: int | None = None,
) -> dict[str, Any]:
    content = request.content.encode("utf-8")
    if len(content) > MAX_SCAN_BYTES:
        raise HTTPException(status_code=413, detail="Text exceeds the 1 MB scan limit.")
    _consume_scan_quota(user, organization_id, "text_scan")
    settings = get_settings(user["id"])
    result = scan_text_for_leaks(
        request.content,
        settings["strict_masking"],
        safe_file_name(request.file_name),
    )
    target_hash = hashlib.sha256(content).hexdigest()
    result["target_hash"] = target_hash
    _save_scan_if_enabled(
        user, settings, "text", target_hash,
        result["total_leaks_found"], result["risk_score"],
        result.get("findings", []),
        organization_id,
    )
    return result


@app.post("/scan/file")
async def scan_file(
    user: CurrentUser,
    file: UploadFile = File(...),
    organization_id: int | None = None,
) -> dict[str, Any]:
    try:
        filename = safe_file_name(file.filename)
        if not is_supported_scan_file(filename):
            raise HTTPException(
                status_code=415,
                detail=(
                    "Unsupported text file. Supported extensions include .py, .java, .js, "
                    ".jsx, .ts, .tsx, .json, .html, .css, .txt, .env, .csv, and .log."
                ),
            )
        content = await file.read(MAX_SCAN_BYTES + 1)
        if len(content) > MAX_SCAN_BYTES:
            raise HTTPException(status_code=413, detail="File exceeds the 1 MB scan limit.")
        text = content.decode("utf-8-sig")
    except UnicodeDecodeError as error:
        raise HTTPException(status_code=400, detail="File must contain valid UTF-8 text.") from error
    finally:
        await file.close()

    _consume_scan_quota(user, organization_id, "file_scan")
    settings = get_settings(user["id"])
    result = scan_text_for_leaks(text, settings["strict_masking"], filename)
    target_hash = hashlib.sha256(content).hexdigest()
    result["target_hash"] = target_hash
    _save_scan_if_enabled(
        user, settings, "file", target_hash,
        result["total_leaks_found"], result["risk_score"],
        result.get("findings", []),
        organization_id,
    )
    return result


@app.post("/aliases", status_code=201)
def add_alias(request: AliasCreateRequest, user: CurrentUser) -> dict[str, Any]:
    base_email = request.base_email.strip().lower()
    if not EMAIL_PATTERN.fullmatch(base_email):
        raise HTTPException(status_code=422, detail="Enter a valid base email address.")
    tag = re.sub(r"[^a-z0-9]+", "-", request.label.lower()).strip("-")[:32]
    if not tag:
        raise HTTPException(status_code=422, detail="Alias label needs letters or numbers.")
    local, domain = base_email.rsplit("@", 1)
    local = local.split("+", 1)[0]
    alias_email = f"{local}+{tag}@{domain}"
    for attempt in range(5):
        candidate = alias_email if attempt == 0 else f"{local}+{tag}-{secrets.token_hex(2)}@{domain}"
        try:
            return create_alias(user["id"], request.label.strip(), candidate)
        except sqlite3.IntegrityError:
            if attempt == 4:
                raise HTTPException(status_code=409, detail="Could not create a unique alias.")
    raise HTTPException(status_code=409, detail="Could not create a unique alias.")


@app.get("/aliases")
def aliases(user: CurrentUser) -> list[dict[str, Any]]:
    return get_aliases(user["id"])


@app.delete("/aliases/{alias_id}", status_code=204)
def remove_alias(alias_id: int, user: CurrentUser) -> None:
    if not delete_alias(user["id"], alias_id):
        raise HTTPException(status_code=404, detail="Alias not found.")


@app.get("/settings")
def read_settings(user: CurrentUser) -> dict[str, Any]:
    return _settings_response(user, get_settings(user["id"]))


@app.put("/settings")
def save_settings(request: SettingsUpdateRequest, user: CurrentUser) -> dict[str, Any]:
    supplied = request.model_dump(exclude_unset=True)
    old_settings = get_settings(user["id"])

    full_name = user["full_name"]
    if "full_name" in supplied:
        full_name = supplied["full_name"].strip()
        if len(full_name) < 2:
            raise HTTPException(status_code=422, detail="Display name must contain at least 2 characters.")

    new_password_hash = None
    if supplied.get("new_password"):
        current_password = supplied.get("current_password")
        if not current_password or not PASSWORD_CONTEXT.verify(current_password, user["password_hash"]):
            raise HTTPException(status_code=400, detail="Current password is incorrect.")
        if len(supplied["new_password"].encode("utf-8")) > 72:
            raise HTTPException(status_code=422, detail="Password must be at most 72 UTF-8 bytes.")
        new_password_hash = PASSWORD_CONTEXT.hash(supplied["new_password"])
    settings_values = {
        "hibp_api_key_encrypted": old_settings["hibp_api_key_encrypted"],
        "github_token_encrypted": old_settings["github_token_encrypted"],
        "risk_threshold": supplied.get("risk_threshold", old_settings["risk_threshold"]),
        "strict_masking": supplied.get("strict_masking", old_settings["strict_masking"]),
        "auto_save_history": supplied.get("auto_save_history", old_settings["auto_save_history"]),
    }
    for field, column in (
        ("hibp_api_key", "hibp_api_key_encrypted"),
        ("github_token", "github_token_encrypted"),
    ):
        if field in supplied:
            secret = (supplied[field] or "").strip()
            settings_values[column] = _encrypt_secret(secret) if secret else None
    update_account_settings(user["id"], full_name, settings_values, new_password_hash)
    if new_password_hash:
        database.revoke_user_sessions(user["id"], user.get("token_jti"))
    updated_user = database.get_user_by_id(user["id"])
    return _settings_response(updated_user, get_settings(user["id"]))


@app.get("/settings/export")
def export_user_data(user: CurrentUser) -> dict[str, Any]:
    return {
        "exported_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "investigations": get_history(user["id"])["items"],
        "tracked_aliases": get_aliases(user["id"]),
    }


@app.delete("/settings/data", status_code=204)
def wipe_user_data(user: CurrentUser) -> None:
    delete_user_data(user["id"])


@app.get("/history")
def history(
    user: CurrentUser,
    q: Annotated[str | None, Query(max_length=100)] = None,
    page: Annotated[int, Query(ge=1)] = 1,
    page_size: Annotated[int, Query(ge=1, le=100)] = 50,
    scan_type: Annotated[str | None, Query(max_length=30)] = None,
    sort_order: Annotated[str, Query(pattern="^(asc|desc)$")] = "desc",
    organization_id: int | None = None,
) -> dict[str, Any]:
    membership = _organization_context(user, organization_id)
    if scan_type and scan_type not in {"email", "text", "file"}:
        raise HTTPException(status_code=422, detail="Unsupported investigation type.")
    result = get_history(
        user["id"],
        q,
        page,
        page_size,
        scan_type,
        sort_order,
        organization_id if membership else None,
    )
    for item in result["items"]:
        item["can_delete"] = (
            membership is None
            or membership["role"] == "admin"
            or item["user_id"] == user["id"]
        )
        item.pop("user_id", None)
    return result


@app.get("/history/{investigation_id}")
def investigation_detail(
    investigation_id: int,
    user: CurrentUser,
    organization_id: int | None = None,
) -> dict[str, Any]:
    membership = _organization_context(user, organization_id)
    investigation = get_investigation(
        user["id"],
        investigation_id,
        organization_id if membership else None,
    )
    if investigation is None:
        raise HTTPException(status_code=404, detail="Investigation not found.")
    return investigation


@app.delete("/history/{investigation_id}", status_code=204)
def remove_investigation(
    investigation_id: int,
    user: CurrentUser,
    organization_id: int | None = None,
) -> None:
    membership = _organization_context(user, organization_id)
    existing = get_investigation(
        user["id"],
        investigation_id,
        organization_id if membership else None,
    )
    if existing is None:
        raise HTTPException(status_code=404, detail="Investigation not found.")
    if membership and membership["role"] == "viewer":
        raise HTTPException(status_code=403, detail="Viewer role cannot delete investigations.")
    if membership and existing["user_id"] != user["id"] and membership["role"] != "admin":
        raise HTTPException(status_code=403, detail="Only the investigation owner or an organization admin can delete it.")
    if not delete_investigation(user["id"], investigation_id, organization_id if membership else None):
        raise HTTPException(status_code=404, detail="Investigation not found.")


@app.get("/analytics")
def analytics(user: CurrentUser, organization_id: int | None = None) -> dict[str, Any]:
    settings = get_settings(user["id"])
    membership = _organization_context(user, organization_id)
    return get_dashboard_summary(
        user["id"],
        settings["risk_threshold"],
        organization_id if membership else None,
    )


def _report_payload(investigation: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": investigation["id"],
        "created_at": investigation["created_at"],
        "scan_type": investigation["scan_type"],
        "target_hash": investigation["target_hash"],
        "leak_count": investigation["leak_count"],
        "risk_score": investigation["risk_score"],
        "status": investigation["status"],
        "severity_counts": investigation["severity_counts"],
        "category_counts": investigation["category_counts"],
        "findings": investigation["findings"],
    }


@app.get("/reports/{investigation_id}/json")
def json_report(
    investigation_id: int,
    user: CurrentUser,
    organization_id: int | None = None,
) -> JSONResponse:
    membership = _organization_context(user, organization_id)
    investigation = get_investigation(
        user["id"],
        investigation_id,
        organization_id if membership else None,
    )
    if investigation is None:
        raise HTTPException(status_code=404, detail="Report not found.")
    return JSONResponse(
        content=_report_payload(investigation),
        headers={"Content-Disposition": f'attachment; filename="privacyshield-report-{investigation_id}.json"'},
    )


@app.get("/reports/{investigation_id}/pdf")
def pdf_report(
    investigation_id: int,
    user: CurrentUser,
    organization_id: int | None = None,
) -> StreamingResponse:
    from io import BytesIO

    from reportlab.lib.pagesizes import letter
    from reportlab.lib.utils import simpleSplit
    from reportlab.pdfgen import canvas

    membership = _organization_context(user, organization_id)
    investigation = get_investigation(
        user["id"],
        investigation_id,
        organization_id if membership else None,
    )
    if investigation is None:
        raise HTTPException(status_code=404, detail="Report not found.")
    buffer = BytesIO()
    pdf = canvas.Canvas(buffer, pagesize=letter)
    width, height = letter
    y = height - 52

    def pdf_text(value: Any) -> str:
        return str(value).encode("latin-1", "replace").decode("latin-1")

    pdf.setTitle(f"PrivacyShield investigation {investigation_id}")
    pdf.setFont("Helvetica-Bold", 18)
    pdf.drawString(48, y, "PrivacyShield Investigation Report")
    y -= 32
    pdf.setFont("Helvetica", 10)
    summary = [
        f"Investigation: {investigation_id}",
        f"Timestamp: {pdf_text(investigation['created_at'])}",
        f"Type: {pdf_text(investigation['scan_type'])}",
        f"Risk score: {investigation['risk_score']}/100",
        f"Findings: {investigation['leak_count']}",
        f"Target SHA-256: {investigation['target_hash']}",
    ]
    for line in summary:
        pdf.drawString(48, y, line)
        y -= 16
    y -= 10
    pdf.setFont("Helvetica-Bold", 12)
    pdf.drawString(48, y, "Severity summary")
    y -= 18
    pdf.setFont("Helvetica", 10)
    for severity, count in sorted(investigation["severity_counts"].items()):
        pdf.drawString(56, y, f"{severity}: {count}")
        y -= 15
    y -= 8
    pdf.setFont("Helvetica-Bold", 12)
    pdf.drawString(48, y, "Findings and remediation")
    y -= 20
    for index, finding in enumerate(investigation["findings"], start=1):
        text = (
            f"{index}. {finding.get('severity', 'Informational')} - "
            f"{finding.get('type', 'Finding')} (line {finding.get('line_number', 'n/a')})"
        )
        lines = simpleSplit(pdf_text(text), "Helvetica-Bold", 10, width - 96)
        detail_lines = simpleSplit(
            pdf_text(
                f"Masked value: {finding.get('masked_value', '[masked]')} | "
                f"{finding.get('explanation', '')} | "
                f"Remediation: {finding.get('remediation', '')}"
            ),
            "Helvetica",
            9,
            width - 112,
        )
        for line in lines:
            if y < 60:
                pdf.showPage()
                y = height - 52
            pdf.setFont("Helvetica-Bold", 10)
            pdf.drawString(52, y, line)
            y -= 14
        for line in detail_lines:
            if y < 60:
                pdf.showPage()
                y = height - 52
            pdf.setFont("Helvetica", 9)
            pdf.drawString(64, y, line)
            y -= 12
        y -= 8
    pdf.save()
    buffer.seek(0)
    return StreamingResponse(
        buffer,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="privacyshield-report-{investigation_id}.pdf"'},
    )


@app.delete("/history", status_code=204)
def delete_history(user: CurrentUser, organization_id: int | None = None) -> None:
    membership = _organization_context(user, organization_id)
    if membership:
        _require_organization_admin(membership)
    clear_history(user["id"], organization_id if membership else None)
