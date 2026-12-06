# PrivacyShield Security Review

**Review date:** 2026-12-06
**Status:** Backend and canonical frontend checks pass, and the known staged credential snapshots have been refreshed for verification. The existing default-port API is still stale, and production operations remain unverified. Do not declare this launch production-ready.

## Project structure

The canonical Phase 3 application is this nested project tree:

- API entry point: `backend/app.py`, started with `uvicorn app:app` from `backend\`.
- Frontend entry point: `frontend\`, built with `npm run build`.

Older backend and frontend copies remain at the outer workspace level. They were not deleted; both backend copies received the JWT and demo-account fixes. The outer README now directs users to this canonical tree.

## Final verification

- Backend: `.venv\Scripts\python.exe -m unittest discover -s tests -v` — **30 passed**, including registration/login/logout, reset/session revocation, TOTP, RBAC/tenant isolation, authentication throttling, PII/secret scanning, risk scoring/remediation, file validation, reports, analytics, and usage-limit tests.
- Canonical frontend: `npm run lint` and `npm run build` — **passed**. No frontend test script or `*.test.*`/`*.spec.*` source files were found.
- Legacy frontend authentication component: linted with the canonical Oxlint binary after removing its hardcoded demo login; pass. Its own dependency installation is absent, so its full standalone build was not run.
- Browser smoke check on an isolated canonical stack: registration, dashboard, scan, masked history, report center, team/billing, settings/2FA entry, notifications, and navigation rendered; a synthetic scan was saved and masked. No console/API errors appeared on that isolated page.
- The shared app on port 5173 is pointed at the existing API on port 8000. That API advertises only 15 OpenAPI paths and lacks `/organizations`; the browser reports `Could not load organizations: Not Found`. The isolated canonical API on port 8123 exposed 38 paths, including organizations and reports, and returned a healthy status. The default-port service mismatch remains unresolved.
- Both `.gitignore` files now exclude `.env*` (except `.env.example`), `.venv`, virtualenvs, SQLite/database sidecars, logs, key/certificate files, build output, and report directories/files. `git ls-files` found no real environment files, virtual environments, databases, reports, or private-key files; the placeholder-only `.env.example` is intentionally included.
- The working tree contains no published demo password or legacy JWT fallback in application code. The staged versions were refreshed and rescanned after the security fixes; no demo password or fallback signing key remains in the staged source.
- Documented SQLite backup/integrity-check/restore commands were exercised against a temporary database; the integrity check and data restore passed. This does not constitute a production recovery rehearsal.

## Findings and status

| # | Severity | Finding | Status |
|---|---|---|---|
| 1 | Critical | A predictable fallback JWT signing secret could allow token forgery in the outer backend. | Fixed in both backends; covered by startup tests. |
| 2 | High | A known demo account was created automatically in the outer backend. | Fixed in both backends; demos require explicit development/test opt-in. |
| 3 | High | The nested Phase 3 backend used the same fallback JWT signing secret. | Fixed; startup fails closed without an acceptable configured key. |

## Fixes implemented

- Both `backend\app.py` copies load `JWT_SECRET_KEY` through `security_config.py`. Startup/import fails if the setting is absent, under 32 UTF-8 bytes, insufficiently diverse, or matches the fingerprint of the known compromised development key. No default signing key is substituted.
- Tests explicitly set `APP_ENV=test` and an isolated test-only signing key before importing the application.
- Demo users are not seeded by default. `ENABLE_DEMO_ACCOUNT=true` and `DEMO_ACCOUNT_PASSWORD` are both required, and are accepted only in `development` or `test`; production configuration that attempts to enable a demo is rejected.
- When demo access is not enabled, startup replaces the password hash of any previously seeded reserved demo account with a random unusable password, preserving its stored data.
- The outer legacy database initializer now supports startup without a demo user and only backfills legacy investigation ownership when that user exists.
- Removed the hardcoded demo email/password defaults, demo-login action, and credential display from the retained outer frontend's sign-in page.
- Added focused security regression tests for missing/known/weak keys, both backend copies, production demo prevention, and invalidating an existing seeded demo login.
- Added SQLite-backed authentication request throttling for selected sensitive POST routes. Each client IP is represented by an HMAC-derived identifier; requests are limited to 10 per route per 60-second window and receive `429` with `Retry-After` when exceeded.
- Added a focused ASGI test for the limit, separate client buckets, CORS headers on throttled responses, and absence of raw client addresses in stored keys.

## Unresolved findings

- The built-in rate limiter is single-host/SQLite only, is per client IP rather than per account, and does not implement account lockout. A distributed deployment needs a shared rate-limit backend; proxy client-address forwarding must trust only the known proxy.
- No production reverse-proxy/TLS, process supervision, CI security pipeline, or monitoring/error reporting was verified. The documented backup/restore steps were smoke-tested only with a temporary local database, not rehearsed in production.
- SQLite remains the database. Its file permissions and backup protection need operational controls; multi-instance deployments need a managed database or equivalent concurrency-safe storage.
- The shared default-port frontend/backend pair is not healthy: the frontend on port 5173 points to the existing API on port 8000, which lacks the canonical organization routes and returns 404 for that request. The older shared service was left running and unchanged.

## Unverified items

- No production environment was launched. Secret-manager injection, HTTPS/proxy configuration, backup restoration, and key rotation have not been tested.
- SMTP, billing, AI, push notifications, and live breach-intelligence integrations were not tested with real provider credentials. Their availability remains configuration- or implementation-dependent as documented in the README.
- No dependency advisory scan was run as part of this fixes pass.
- The noncanonical frontend was linted at the modified auth component only; its full build was not run because its local dependencies are missing.

Passing these checks does not resolve the operational findings above, and is not a production readiness approval.
