<<<<<<< HEAD
# PrivacyShield
Context-Aware Personal Data Leakage Detection and Prevention System
=======
# Personal Data Leakage Investigator

A local-first security and privacy platform for investigating likely account exposure, auditing code and text for sensitive values, checking password exposure using the Have I Been Pwned (HIBP) range protocol, and attributing future spam to tagged email aliases.

The project is a development-ready reference implementation, not a hosted breach-intelligence product or legal service. Included breach records are synthetic examples only.

## What it does

- **Per-user accounts:** JWT bearer authentication, bcrypt password hashes, default investigator settings, and account-scoped history.
- **Website/app attribution:** SHA-256 email matching against synthetic records with platform, domain, app type, breach date, exposed fields, simulated attack vector, and placeholder privacy contact.
- **Opt-in live intelligence:** Optional HIBP email breach lookup using a configured key and optional GitHub repository metadata search. The target email is sent only to providers the investigator explicitly enables.
- **Password range check:** SHA-1 runs locally; only the first five hexadecimal characters go to `api.pwnedpasswords.com`. The suffix is matched locally, and the password is not logged or persisted.
- **Alias tracker:** Create plus-address tags per service, retain them in the user's account, and show attribution when an alias is investigated.
- **Text and file scans:** Line-numbered detections for email, Indian phone, Aadhaar, PAN, Luhn-valid credit-card numbers, AWS access keys, and common API tokens. Output includes masking, severity, confidence, and a one-way hash.
- **Settings:** Encrypted-at-rest integration keys, risk threshold, strict masking, automatic history saving, profile/password update, export, and user-data wipe.
- **SOC dashboard:** Six views, alert indicator, breach timeline, source attribution, takedown-request template, searchable history, and JSON/PDF exports.

## Requirements

- Python 3.10+
- Node.js 20.19+ or 22.12+
- Internet access for optional live HIBP/GitHub lookups and password range checks

## Run on Windows PowerShell

Open two terminals from the project root.

### Terminal 1: API

```powershell
cd .\backend
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
uvicorn app:app --reload
```

The API listens at `http://localhost:8000`; OpenAPI docs are at `http://localhost:8000/docs`. If script activation is blocked, run `Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass` and activate again.

### Terminal 2: dashboard

```powershell
cd .\frontend
npm install
npm run dev
```

Open `http://localhost:5173`. Optionally set a different API origin in `frontend\.env.local`:

```text
VITE_API_URL=http://localhost:8000
```

## Demo account

```text
investigator@cyber.io
Admin@1234
```

The demo account is inserted on first API startup and is for local evaluation only. Remove or change it before deployment. Registration is available on the sign-in page.

## API routes

All routes other than `/` health and the two auth routes require `Authorization: Bearer <JWT>`.

| Method | Route | Description |
|---|---|---|
| `POST` | `/auth/register` | Register and receive an expiring access token |
| `POST` | `/auth/login` | Sign in and receive an expiring access token |
| `GET` | `/auth/me` | Current account profile |
| `POST` | `/investigate/email` | Local hash match and explicitly opted-in live lookups |
| `POST` | `/investigate/password` | HIBP K-anonymity password lookup; never saved |
| `POST` / `GET` / `DELETE /{id}` | `/aliases` | Create, list, and remove tagged email aliases |
| `POST` | `/scan/text` | Scan content, returning line-numbered findings |
| `POST` | `/scan/file` | Scan a UTF-8 text upload up to 1 MB |
| `GET` / `DELETE` | `/history` | Search or clear the current user's history |
| `GET` / `PUT` | `/settings` | Read or update profile, integrations, and privacy options |
| `GET` | `/settings/export` | Export this account's history and tracked aliases |
| `DELETE` | `/settings/data` | Wipe this account's history and aliases |

SQLite is stored at `backend/investigations.db`. It contains `users`, `user_settings`, `tracked_aliases`, and `investigations`; account settings are seeded for the demo and every new user.

## Configuration and integrations

In PowerShell, configure a strong deployment secret before starting:

```powershell
$env:APP_ENV = "production"
$env:JWT_SECRET_KEY = "<generate-and-store-a-unique-secret-of-at-least-32-random-bytes>"
uvicorn app:app --reload
```

The application refuses production startup if `JWT_SECRET_KEY` is missing. Integration credentials configured in Settings are encrypted using a key derived from this secret. Keep the secret stable and backed up; changing it makes saved integration keys unreadable and invalidates existing JWTs. Do not commit credentials or the SQLite database.

HIBP email breach lookup requires an API key from Have I Been Pwned. GitHub token use is optional; without one the app uses GitHub's unauthenticated public search limits. The email view asks before sending the target to either provider. The password range endpoint never transmits the full password, but does require network access.

## Architecture

```text
React + Vite + Tailwind CSS v4
  AuthPage ─ DashboardLayout ─ Email / Code / File / Password+Alias / History / Settings
                                  │ JWT bearer requests
                                  ▼
FastAPI ─ auth + investigations + settings + aliases + history
  ├─ scanner.py: pattern checks, hashes, risk, HIBP range, OSINT and notices
  └─ database.py: sqlite3 users, settings, aliases and account-scoped scans
```

## Privacy, safety, and limitations

- Investigated email addresses are hashed for local breach matching and history; text/file scan contents are processed in memory and not persisted. Account email is retained because it is needed for login. Tagged aliases are stored so they can be listed and attributed.
- Integration tokens are encrypted at rest; settings responses only return whether a key is configured. Passwords are bcrypt-hashed. API validation errors omit submitted field values.
- A GitHub search result is not proof of exposure: repository search does not comprehensively index source code, commits, or private content.
- The password range API receives only a five-character SHA-1 prefix, following HIBP's K-anonymity protocol. No network request contains the full password.
- Local mock records use reserved `.example` domains and placeholder DPO contacts. They do not allege real incidents involving the named sample services. Verify official privacy contacts and any incident independently before sending a request.
- Takedown text is a general template, not legal advice. GDPR or India's DPDP Act 2023 rights depend on jurisdiction, facts, and applicable exceptions.
- This demonstration does not include MFA, email verification, password reset, a production session-cookie strategy, account lockout, or a full operational audit system.

Before public deployment, use HTTPS, remove the demo account, add rate-limiting and account recovery, review the token storage model, configure database backups/retention, and assess legal and third-party data handling obligations.
>>>>>>> dfa53d2 (Initial commit)
