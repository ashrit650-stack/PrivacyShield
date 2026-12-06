import base64
import hashlib
import os
import re
import secrets
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Annotated, Any

import jwt
from cryptography.fernet import Fernet, InvalidToken
from fastapi import Depends, FastAPI, File, HTTPException, Query, Request, UploadFile
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from passlib.context import CryptContext
from pydantic import BaseModel, Field

import database
from database import (
    clear_history,
    create_alias,
    delete_alias,
    delete_user_data,
    find_alias,
    get_aliases,
    get_history,
    get_settings,
    initialize_database,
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
    scan_text_for_leaks,
    search_live_breaches,
    search_public_github,
)


MAX_SCAN_BYTES = 1_000_000
ALLOWED_FILE_EXTENSIONS = {".txt", ".csv", ".json", ".env", ".log"}
EMAIL_PATTERN = re.compile(r"^[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}$", re.I)
DEMO_EMAIL = "investigator@cyber.io"
DEMO_PASSWORD = "Admin@1234"
TOKEN_TTL = timedelta(hours=8)
JWT_SECRET = os.getenv("JWT_SECRET_KEY")
if os.getenv("APP_ENV", "development").lower() == "production" and not JWT_SECRET:
    raise RuntimeError("JWT_SECRET_KEY must be configured in production.")
JWT_SECRET = JWT_SECRET or "local-development-secret-change-before-deploying"
ENCRYPTION_KEY = base64.urlsafe_b64encode(
    hashlib.sha256(f"{JWT_SECRET}:user-settings".encode("utf-8")).digest()
)
SETTINGS_CIPHER = Fernet(ENCRYPTION_KEY)
PASSWORD_CONTEXT = CryptContext(schemes=["bcrypt"], deprecated="auto")
BEARER = HTTPBearer(auto_error=False)

app = FastAPI(
    title="Personal Data Leakage Investigator",
    description="Privacy-conscious PII and exposure scanning for data you are authorized to assess.",
    version="1.0.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173"],
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "DELETE"],
    allow_headers=["Authorization", "Content-Type"],
)


class RegisterRequest(BaseModel):
    full_name: str = Field(min_length=2, max_length=100)
    email: str = Field(min_length=3, max_length=254)
    password: str = Field(min_length=10, max_length=72)


class LoginRequest(BaseModel):
    email: str = Field(min_length=3, max_length=254)
    password: str = Field(min_length=1, max_length=72)


class TextScanRequest(BaseModel):
    content: str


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
    token = jwt.encode(
        {"sub": str(user["id"]), "exp": expires_at},
        JWT_SECRET,
        algorithm="HS256",
    )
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
    except (jwt.InvalidTokenError, KeyError, TypeError, ValueError):
        raise unauthorized
    user = database.get_user_by_id(user_id)
    if user is None:
        raise unauthorized
    return user


CurrentUser = Annotated[dict[str, Any], Depends(get_current_user)]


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
    }


def _save_scan_if_enabled(
    user: dict[str, Any],
    settings: dict[str, Any],
    scan_type: str,
    target_hash: str,
    count: int,
    risk_score: int,
) -> None:
    if settings["auto_save_history"]:
        save_investigation(user["id"], scan_type, target_hash, count, risk_score)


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
    initialize_database(PASSWORD_CONTEXT.hash(DEMO_PASSWORD))


@app.get("/")
def health_check() -> dict[str, str]:
    return {"status": "online"}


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
    return _issue_token(user)


@app.get("/auth/me")
def who_am_i(user: CurrentUser) -> dict[str, Any]:
    return _public_user(user)


@app.post("/investigate/email")
def investigate_email(request: EmailCheckRequest, user: CurrentUser) -> dict[str, Any]:
    email = request.email.strip()
    if not EMAIL_PATTERN.fullmatch(email):
        raise HTTPException(status_code=422, detail="Enter a valid email address.")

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
        len(breaches) + len(mentions), risk_score,
    )
    return result


@app.post("/investigate/password")
def investigate_password(request: PasswordCheckRequest, _user: CurrentUser) -> dict[str, Any]:
    if len(request.password.encode("utf-8")) > 4096:
        raise HTTPException(status_code=413, detail="Password exceeds the supported length.")
    return check_password_k_anonymity(request.password)


@app.post("/scan/text")
def scan_text(request: TextScanRequest, user: CurrentUser) -> dict[str, Any]:
    content = request.content.encode("utf-8")
    if len(content) > MAX_SCAN_BYTES:
        raise HTTPException(status_code=413, detail="Text exceeds the 1 MB scan limit.")
    settings = get_settings(user["id"])
    result = scan_text_for_leaks(request.content, settings["strict_masking"])
    target_hash = hashlib.sha256(content).hexdigest()
    result["target_hash"] = target_hash
    _save_scan_if_enabled(
        user, settings, "text", target_hash,
        result["total_leaks_found"], result["risk_score"],
    )
    return result


@app.post("/scan/file")
async def scan_file(user: CurrentUser, file: UploadFile = File(...)) -> dict[str, Any]:
    filename = Path(file.filename or "").name
    extension = ".env" if filename.lower() == ".env" else Path(filename).suffix.lower()
    if extension not in ALLOWED_FILE_EXTENSIONS:
        raise HTTPException(
            status_code=415,
            detail="Supported file types are .env, .log, .csv, .json, and .txt.",
        )
    content = await file.read(MAX_SCAN_BYTES + 1)
    if len(content) > MAX_SCAN_BYTES:
        raise HTTPException(status_code=413, detail="File exceeds the 1 MB scan limit.")
    try:
        text = content.decode("utf-8-sig")
    except UnicodeDecodeError as error:
        raise HTTPException(status_code=400, detail="File must contain valid UTF-8 text.") from error
    finally:
        await file.close()

    settings = get_settings(user["id"])
    result = scan_text_for_leaks(text, settings["strict_masking"])
    target_hash = hashlib.sha256(content).hexdigest()
    result["target_hash"] = target_hash
    _save_scan_if_enabled(
        user, settings, "file", target_hash,
        result["total_leaks_found"], result["risk_score"],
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
    updated_user = database.get_user_by_id(user["id"])
    return _settings_response(updated_user, get_settings(user["id"]))


@app.get("/settings/export")
def export_user_data(user: CurrentUser) -> dict[str, Any]:
    return {
        "exported_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "investigations": get_history(user["id"]),
        "tracked_aliases": get_aliases(user["id"]),
    }


@app.delete("/settings/data", status_code=204)
def wipe_user_data(user: CurrentUser) -> None:
    delete_user_data(user["id"])


@app.get("/history")
def history(user: CurrentUser, q: Annotated[str | None, Query(max_length=100)] = None) -> list[dict[str, Any]]:
    return get_history(user["id"], q)


@app.delete("/history", status_code=204)
def delete_history(user: CurrentUser) -> None:
    clear_history(user["id"])
