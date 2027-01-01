# Identifier HMAC protocol

## Scope

This module currently supports `national_id` only. It normalizes Iranian national IDs to ten ASCII digits, validates the checksum, and calculates HMAC-SHA-256 digests. It does not encrypt identifiers. `encryptedValue` must be ciphertext created by a separate encryption service and key-management process.

## Key material

Set `IDENTIFIER_HMAC_KEYS_JSON` in the process environment or secret manager. Example structure (replace every placeholder with a cryptographically random secret; never commit real key material):

```json
{"national_id":{"1":"<base64-encoded-random-key-at-least-32-bytes>"}}
```

The database table `user_identifier_hmac_keys` is authoritative for key states. The environment contains key material only. Every database key in `write_active` or `read_only` state must have corresponding key material in the environment. `retired` keys are not used for lookup or new digest creation.

Use a secret manager in production. Do not place real secrets in source control, `.env.example`, logs, support tickets, or chat messages. Restrict access to the application process and rotate credentials if exposed.

## Claim protocol

`claimIdentifier()` performs the following operations in one PostgreSQL transaction:

1. Normalize and validate the supplied national ID.
2. Acquire `lock_user_identifier_type('national_id')`.
3. Read the HMAC registry and require exactly one `write_active` key.
4. Require key material for every non-retired registry version.
5. Calculate a digest for every non-retired version and search for a match across all versions.
6. Reject the claim if any digest already exists.
7. Insert `user_identifiers` and one digest row per non-retired key version.

All application paths that claim or change ownership of an identifier must use the same advisory-lock protocol. Direct SQL writers that bypass it can still create cross-version duplicates; the database unique indexes only enforce uniqueness within each key version.

## Lookup protocol

`findIdentifierByValue()` loads all non-retired registry versions, calculates each corresponding digest, and searches all versions. More than one matching identifier record is treated as an integrity failure. The returned record includes both identifier and user status; authentication code must reject suspended or disabled users and must not treat a matching identifier as proof of identity verification.

## Rotation procedure

1. Generate a new independent random key of at least 32 bytes using an approved secret manager/KMS workflow.
2. Deploy the new key alongside all currently non-retired keys to every application instance. Do not change the database state until all instances have the new material.
3. In a controlled database transaction, first call `SELECT public.lock_user_identifier_type('national_id')`, then change the old `write_active` row to `read_only` and insert or promote the new version to `write_active`. The rotation transaction must use the same advisory lock as claims so registry changes cannot interleave with identifier claims. Respect the partial unique index allowing only one write-active key.
4. New identifier claims write digests for both old and new non-retired versions. Lookups calculate both.
5. Existing permanent identifiers and pending registration requests must be backfilled under the per-identifier-type advisory lock before an old version can be retired. For permanent identifiers, decrypt each active identifier. For pending registration requests, decrypt each pending request using its request UUID as the encryption context. Normalize each value, calculate the new digest, and insert it idempotently. Never attempt to reconstruct plaintext from an old HMAC digest.
6. Verify that every active user identifier and every pending registration request has the new digest, and that no application instance still depends on the old version.
7. Only then mark the old key `retired`. Keep the old secret available until all required migration and rollback windows have ended. Do not delete the registry row while digest rows reference it; Migration 013's foreign key prevents that.

Rotation/backfill is an operational procedure and is not automated by the current service module. Do not retire a key until a separately reviewed backfill job and reconciliation report have succeeded. In particular, do not retire a key while any pending row in `registration_request_digests` still references that version; otherwise pending-request duplicate detection across key versions can be weakened. Keep the corresponding HMAC secret configured until those pending requests are approved or rejected, or until their digests have been safely backfilled.

## Error handling and privacy

Never log raw identifiers, normalized identifiers, HMAC digests, encrypted values, or key material. The service uses a deliberately generic public conflict message; API handlers must preserve that behavior and must not reveal whether a particular national ID belongs to an account. Rate limiting and abuse monitoring must be added at the API boundary before exposing lookup endpoints.
