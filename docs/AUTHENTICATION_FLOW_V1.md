# Authentication Flow v1

This branch adds the first API authentication flow on top of the existing identity, credential, session, refresh-token, login-attempt, and security-event tables. It does not add or execute database migrations.

## Routes

All routes are prefixed with `/api/v1/auth`.

| Method | Route | Authentication | Purpose |
|---|---|---|---|
| POST | `/register` | No | Create an account with a national ID and a user-chosen password |
| POST | `/login` | No | Verify credentials and create a session |
| POST | `/refresh` | No | Rotate a refresh token |
| POST | `/logout` | Bearer access token | Revoke the current session |
| POST | `/change-password` | Bearer access token | Change password and revoke every active session |
| GET | `/me` | Bearer access token | Read the current user's basic profile |

Responses containing tokens set `Cache-Control: no-store`.

## Required environment secrets

Set these values in the local `.env` file or a proper secret manager. Never commit actual secrets.

- `ACCESS_TOKEN_SECRET`: at least 32 cryptographically random bytes, used only to sign access tokens.
- `IDENTIFIER_HMAC_KEYS_JSON`: versioned HMAC keyring; each national-ID key must be at least 32 random bytes, Base64 encoded.
- `IDENTIFIER_ENCRYPTION_KEYS_JSON`: independent AES-256-GCM keyring; each key must be exactly 32 random bytes, Base64 encoded.
- `IDENTIFIER_ENCRYPTION_ACTIVE_KEY_VERSION`: version used for new encrypted identifiers.

The HMAC and encryption key material must be independent. Keep old key versions available while stored data still depends on them. The database registry in `user_identifier_hmac_keys` must contain exactly one `write_active` key for `national_id`; all non-retired versions must have corresponding secret material in the environment.

The application startup now fails closed if the access-token secret or identifier keyrings are absent or malformed.

## Password and token policy

- Password hashing uses Argon2id with explicit memory/time/parallelism parameters.
- User-chosen passwords must be 12–128 characters and meet the current character-class policy.
- Access tokens are signed HS256 JWTs with a 15-minute lifetime and are checked against the live session and credential version on each authenticated request.
- Refresh tokens are random 256-bit opaque values. Only SHA-256 hashes are stored in PostgreSQL.
- Refresh rotation is transactional. Reuse of a previously used refresh token revokes the associated session and its refresh-token family; presenting a token revoked by logout or password change is rejected without being misclassified as replay, including a previously-used parent token revoked after rotation.
- Session idle lifetime is 7 days; absolute lifetime is 30 days.
- Changing a password increments `password_version` and revokes all active sessions.
- Login failures are recorded in `login_attempts`; the current identifier-based threshold is 10 failures in 15 minutes.

## Registration state

The registration endpoint creates a platform user and a profile, stores the national ID encrypted and HMAC-indexed, and creates the first session. The identifier is stored as not verified. This endpoint does not perform OTP or external identity verification and does not create a school membership or assign roles. Those workflows must be implemented separately before production onboarding is enabled.

## Local validation

1. Configure the required environment variables with real test-only secrets.
2. Run `npm ci`.
3. Run `npm test`.
4. Run the PostgreSQL HTTP/API and service integration tests only with `NODE_ENV=test` and `DB_NAME=honarestan_auth_migration_test`. The HTTP API test runs inside a rollback-only transaction and leaves no fixtures behind.

Do not point integration tests at the primary database. No migration is needed for this branch; it relies on the already-approved schema through migration 013.

## Current limitations before production

- The rate limiter currently counts failures by identifier; distributed IP-based throttling and shared cache coordination are not implemented.
- No OTP, email/phone verification, account recovery, administrator-created account flow, or membership-request workflow is included here.
- The API should only be exposed over HTTPS in deployment.
- The current refresh-token endpoint accepts the refresh token in a JSON body; clients must keep it in secure platform storage and never log it.
- The current integration suite covers the HTTP registration/login/refresh/logout/password-change paths, basic refresh replay, and the used-parent-after-logout regression. A dedicated simultaneous-refresh concurrency test and distributed IP-based throttling test are still required before considering a merge.
- Expected 4xx client responses are not written to the application error console; server-side 5xx failures remain logged.
