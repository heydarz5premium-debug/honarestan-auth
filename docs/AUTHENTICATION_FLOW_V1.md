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
- `LOGIN_RATE_LIMIT_IP_HMAC_KEYS_JSON`: independent, versioned HMAC keyring for IP rate-limit digests; each key must be at least 32 random bytes, Base64 encoded.
- `LOGIN_RATE_LIMIT_IP_HMAC_ACTIVE_KEY_VERSION`: active IP rate-limit key version (defaults to `1`). Keep previous versions configured until their rate-limit rows have expired.

The HMAC and encryption key material must be independent. Keep old key versions available while stored data still depends on them. The database registry in `user_identifier_hmac_keys` must contain exactly one `write_active` key for `national_id`; all non-retired versions must have corresponding secret material in the environment.

The application startup now fails closed if the access-token secret, identifier keyrings, or IP rate-limit HMAC keyring are absent or malformed.

## Password and token policy

- Password hashing uses Argon2id with explicit memory/time/parallelism parameters.
- User-chosen passwords must be 12–128 characters and meet the current character-class policy.
- Access tokens are signed HS256 JWTs with a 15-minute lifetime and are checked against the live session and credential version on each authenticated request.
- Refresh tokens are random 256-bit opaque values. Only SHA-256 hashes are stored in PostgreSQL.
- Refresh rotation is transactional. Reuse of a previously used refresh token revokes the associated session and its refresh-token family; presenting a token revoked by logout or password change is rejected without being misclassified as replay, including a previously-used parent token revoked after rotation.
- Session idle lifetime is 7 days; absolute lifetime is 30 days.
- Changing a password increments `password_version` and revokes all active sessions.
- Login failures are recorded in `login_attempts` and counted in `login_rate_limits` using atomic PostgreSQL upserts: 10 failures per identifier or 30 failures per IP in a 15-minute window trigger a 15-minute block. Identifier and IP digests use HMAC; raw identifiers are not used as rate-limit keys. A successful login clears that identifier's failure bucket but does not clear the shared IP bucket. Lookups retain configured non-retired HMAC versions during key rotation.

## Registration state

The registration endpoint creates a platform user and a profile, stores the national ID encrypted and HMAC-indexed, and creates the first session. The identifier is stored as not verified. This endpoint does not perform OTP or external identity verification and does not create a school membership or assign roles. Those workflows must be implemented separately before production onboarding is enabled.

## Local validation

1. Configure the required environment variables with real test-only secrets.
2. Run `npm ci`.
3. Run `npm test`.
4. Run the PostgreSQL HTTP/API and service integration tests only with `NODE_ENV=test` and `DB_NAME=honarestan_auth_migration_test`. The HTTP API test runs inside a rollback-only transaction and leaves no fixtures behind.

Do not point integration tests at the primary database. No migration is needed for this branch; it relies on the already-approved schema through migration 013.

## Current limitations before production

- Rate-limit state is shared through PostgreSQL, not an in-memory cache. Counter increments use atomic upserts, so concurrent failures are not lost; requests that passed the initial check before the threshold was reached may still finish. Operational cleanup of expired `login_rate_limits` rows should be scheduled; the table can otherwise grow over time.
- No OTP, email/phone verification, account recovery, administrator-created account flow, or membership-request workflow is included here.
- The API should only be exposed over HTTPS in deployment.
- The current refresh-token endpoint accepts the refresh token in a JSON body; clients must keep it in secure platform storage and never log it.
- Refresh rotation uses a strict replay policy: if two overlapping requests present the same refresh token, one may rotate it and the other is treated as replay, revoking the session. Clients must serialize refresh operations (single-flight) to avoid accidental self-revocation. The integration suite exercises overlapping HTTP refresh requests, identifier throttling, and IP throttling across distinct identifiers. The HTTP API test uses a rollback-only transaction; it does not yet replace a dedicated multi-connection PostgreSQL race test.
- Expected 4xx client responses are not written to the application error console; server-side 5xx failures remain logged.
