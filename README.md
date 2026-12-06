# PrivacyShield

A local-first security and privacy workspace for authorized email exposure investigations, code and file secret scanning, password exposure checks, and tagged email alias tracking. This repository is a development-ready reference application, not a hosted breach-intelligence service or legal service; bundled breach data is synthetic.

## Canonical application tree

The canonical Phase 3 application and deployment entry points are this project tree: `backend\app.py` (`uvicorn app:app`) and `frontend\` (`npm run build`). The workspace also contains older copies at its outer level; those are not the Phase 3 deployment target and should not be used for release builds. Both copies are retained, but this README documents only the canonical nested application.

## Features

- **Authentication:** Registration, bcrypt password hashes, expiring JWT bearer sessions with server-side revocation, optional TOTP two-factor authentication, one-time recovery codes, and SMTP-gated password reset.
- **Organization access:** Organizations with Admin, Member, and Viewer roles; expiring, single-use invitations; organization-scoped investigations; and backend authorization checks.
- **Investigation history:** Paginated search, scan-type filters, ordering, detail access, per-record deletion, and masked scanner findings. Raw scan input is never persisted.
- **Reports and analytics:** Database-backed personal or organization dashboard analytics; JSON and PDF reports generated from saved findings. Sensitive values are masked before storage and export.
- **Usage foundation:** Free, Pro, and Business monthly investigation quotas with recorded usage. Paid checkout is disabled until a real billing provider integration is implemented and configured.
- **Authentication throttling:** Sensitive authentication POST endpoints are limited to 10 requests per client IP per 60-second window. Hashed client identifiers are stored in SQLite; limited requests receive `429` and `Retry-After`.
- **Scanning and investigation:** Synthetic local breach attribution, opt-in HIBP/GitHub lookups, HIBP password range checking, plus-address aliases, and line-numbered static checks for PII and secret-like values.
- **Account settings:** Encrypted integration keys, masking and retention preferences, password update, account data export, and personal history/alias deletion.

## Technology stack

- React 19, Vite, Tailwind CSS, and Oxlint.
- Python 3.10+, FastAPI, Pydantic, SQLite, PyJWT, Passlib/bcrypt, Fernet encryption, and ReportLab.
- No uploaded code is executed. Scanning is static and performed in memory.

## Requirements

- Python 3.10+
- Node.js 20.19+ or 22.12+

## Run locally on Windows PowerShell

Start the API in one terminal:

```powershell
cd .\backend
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
$env:APP_ENV = "development"
$env:JWT_SECRET_KEY = py -c "import secrets; print(secrets.token_urlsafe(32))"
uvicorn app:app --reload
```

Start the frontend in another terminal:

```powershell
cd .\frontend
npm install
npm run dev
```

The API listens on `http://localhost:8000`; OpenAPI docs are at `http://localhost:8000/docs`. The frontend defaults to the current host on port 8000. Override with `frontend\.env.local`:

```text
VITE_API_URL=http://localhost:8000
```

Create an account from the sign-in page. Demo accounts are disabled by default. To explicitly opt in to one for local development only, set `APP_ENV=development`, `ENABLE_DEMO_ACCOUNT=true`, and a private `DEMO_ACCOUNT_PASSWORD` (10–72 UTF-8 bytes). Demo configuration is rejected outside development/test. Without opt-in, startup does not create the account and invalidates any previously seeded demo password without deleting its stored data.

## Configuration

Every environment, including development, requires a unique `JWT_SECRET_KEY`; tests use an isolated test-only key. Startup fails if the key is missing, shorter than 32 bytes, has insufficient character diversity, or matches the known compromised development key. Generate a key with Python's cryptographic random generator:

```powershell
$env:APP_ENV = "production"
$env:JWT_SECRET_KEY = py -c "import secrets; print(secrets.token_urlsafe(32))"
uvicorn app:app
```

The same secret derives the Fernet key used to encrypt saved integration and TOTP secrets. Keep it stable and backed up; rotating it invalidates sessions and makes existing encrypted settings unreadable. Use HTTPS in deployments. Set `CORS_ALLOWED_ORIGINS` to comma-separated trusted frontend origins when hosting outside the local development URLs.

`.env.example` documents supported variables, but the backend does not load dotenv files. Inject values through the process environment or deployment secret manager; do not copy placeholder values into a running deployment.

## Database tests and frontend build

From `backend\`, run the backend suite with an isolated test secret:

```powershell
$env:APP_ENV = "test"
$env:JWT_SECRET_KEY = py -c "import secrets; print(secrets.token_urlsafe(32))"
python -m unittest discover -s tests -v
```

From `frontend\`, run lint and the production build:

```powershell
npm run lint
npm run build
```

There is currently no frontend unit-test script or frontend test suite. `npm run lint` and `npm run build` are the available frontend checks.

Password reset email requires:

- `SMTP_HOST`
- `SMTP_FROM`
- Optional `SMTP_PORT` (defaults to `587`), `SMTP_USERNAME`, `SMTP_PASSWORD`, and `SMTP_USE_SSL=true`
- Optional `PUBLIC_APP_URL` (defaults to `http://localhost:5173`)

Without SMTP configuration, reset requests fail with a configuration-required response and never return reset tokens. Organization invitations are issued as one-time tokens for an administrator to copy and share; email invitation delivery is not implemented.

HIBP email breach lookup needs an API key saved in Settings. GitHub token use is optional. The application asks before sending the target to either external provider. Billing provider credentials alone do not enable paid plans; a supported checkout/webhook integration is not yet implemented.

## API overview

Except for the health check and authentication entry points, endpoints require `Authorization: Bearer <JWT>`. An active organization can be selected with the frontend workspace selector; organization-aware APIs enforce membership and roles.

| Area | Routes |
|---|---|
| Auth | `POST /auth/register`, `/auth/login`, `/auth/login/two-factor`, `/auth/logout`, `/auth/password/forgot`, `/auth/password/reset`, `/auth/two-factor/*`, `/auth/sessions` |
| Organizations | `GET/POST /organizations`, organization members and invitations under `/organizations/{id}` |
| Scanning | `POST /investigate/email`, `/investigate/password`, `/scan/text`, `/scan/file` |
| History | `GET/DELETE /history`, `GET/DELETE /history/{id}` |
| Reports | `GET /reports/{id}/json`, `GET /reports/{id}/pdf` |
| Analytics and plans | `GET /dashboard/summary`, `/analytics`, `/billing/usage`, `/billing/status`, `PUT /billing/plan` |
| Settings and aliases | `GET/PUT /settings`, `/settings/export`, `/settings/data`, and `/aliases` |

SQLite is stored at `backend\investigations.db`. Startup performs additive schema migrations and does not clear existing investigation data. Tables include users, settings, investigations, organizations, memberships, invitations, revocable sessions, password-reset tokens, authentication rate-limit buckets, and usage events. The built-in rate limiter shares this SQLite database and is suitable only for a single host; multi-instance deployments need a shared rate-limit store and managed database.

### Backup and restore

The database contains account information, investigation metadata, and encrypted integration/2FA settings. Store backups outside the repository with restrictive filesystem permissions; never upload them to source control. The SQLite backup API can take a consistent snapshot while the API is running:

```powershell
@'
from pathlib import Path
import sqlite3

Path("backups").mkdir(exist_ok=True)
source = sqlite3.connect(r"backend\investigations.db")
backup = sqlite3.connect(r"backups\privacyshield.db")
source.backup(backup)
backup.close()
source.close()
'@ | py -
```

Verify a backup before relying on it:

```powershell
@'
import sqlite3

connection = sqlite3.connect(r"backups\privacyshield.db")
result = connection.execute("PRAGMA integrity_check").fetchone()[0]
connection.close()
print(result)
if result != "ok":
    raise SystemExit("Backup integrity check failed.")
'@ | py -
```

To restore, stop the API first, validate the backup as above, and use SQLite's backup API to restore it. This replaces the target database contents; retain a separate copy of the current database before proceeding.

```powershell
@'
import sqlite3

source = sqlite3.connect(r"backups\privacyshield.db")
target = sqlite3.connect(r"backend\investigations.db")
source.backup(target)
target.close()
source.close()
'@ | py -
```

Start the API and run the backend tests after restoration. Test backup and restore procedures on a non-production copy before relying on them operationally.

## Production deployment

The repository does not include a production reverse proxy, TLS termination, process supervisor, or multi-instance database configuration. For a single-host deployment:

1. Provision the Python and Node.js requirements and inject secrets through the platform's secret manager.
2. Set `APP_ENV=production`, a unique generated `JWT_SECRET_KEY`, and `CORS_ALLOWED_ORIGINS` to the exact HTTPS frontend origin. Do not enable the demo account.
3. From `backend\`, run `python -m uvicorn app:app --host 127.0.0.1 --port 8000` behind a configured HTTPS reverse proxy and process supervisor. Configure trusted forwarded-client headers only for the proxy's known address; the authentication limiter uses the request's client address.
4. Set `VITE_API_URL` to the HTTPS API URL before building. From `frontend\`, run `npm run build` and serve `dist\` through the HTTPS frontend host.
5. Apply normal database filesystem permissions, schedule encrypted/off-host backups, and rehearse a restore. Do not expose the SQLite file or API directly to the public internet without the proxy/TLS and operational controls.

Deployment, TLS, proxy trust, monitoring, recovery, and key rotation have not been tested in a production environment. This project does not provide production hosting configuration.

## Privacy and operational limitations

- Uploaded and pasted content is scanned in memory, size/extension checked, never executed, and not stored. Scanner findings are masked before they are saved for reports. Investigated emails are hashed for local matching; account email is retained for authentication.
- Passwords use bcrypt; reset tokens, invitations, recovery codes, and session identifiers are not stored as reusable plaintext secrets. Never place secrets in logs or source control.
- HIBP password checks transmit only the first five characters of a SHA-1 digest. The full password is not sent or persisted.
- Local breach records and `.example` contacts are synthetic and are not claims about real incidents. Verify any real-world information and contact details independently.
- PDF creation is local through ReportLab. Reports include saved masked findings and remediation, not original scan contents.
- Email delivery, paid billing, push notifications, a production audit-event pipeline, and an AI assistant integration remain unavailable until their services and operational controls are implemented. The AI screen is informational and does not transmit scan data.
- Protect the SQLite file and backups with filesystem access controls. The built-in authentication limiter is single-host only; multi-instance deployments need a shared rate-limit store and managed database. Email verification, monitoring, retention controls, and a reviewed key-rotation strategy remain operational requirements.
- The default development ports can conflict with older local PrivacyShield processes; verify that the frontend is communicating with this canonical backend before relying on browser results.
