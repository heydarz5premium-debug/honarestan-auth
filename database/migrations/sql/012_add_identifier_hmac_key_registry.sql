-- Migration 012: Registry for HMAC lookup-key rotation.
-- Key material is NEVER stored in this table.
-- Cross-version uniqueness requires the application transaction protocol
-- documented in docs/IDENTIFIER_HMAC_ROTATION.md.

CREATE TABLE public.user_identifier_hmac_keys (
    identifier_type VARCHAR(30) NOT NULL,
    key_version SMALLINT NOT NULL,
    key_state VARCHAR(20) NOT NULL,
    activated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    retired_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT pk_user_identifier_hmac_keys
        PRIMARY KEY (identifier_type, key_version),
    CONSTRAINT chk_user_identifier_hmac_keys_type
        CHECK (NULLIF(BTRIM(identifier_type), '') IS NOT NULL),
    CONSTRAINT chk_user_identifier_hmac_keys_version
        CHECK (key_version > 0),
    CONSTRAINT chk_user_identifier_hmac_keys_state
        CHECK (key_state IN ('write_active', 'read_only', 'retired')),
    CONSTRAINT chk_user_identifier_hmac_keys_retirement
        CHECK (
            (key_state = 'retired' AND retired_at IS NOT NULL)
            OR
            (key_state <> 'retired' AND retired_at IS NULL)
        )
);

CREATE UNIQUE INDEX uq_user_identifier_hmac_one_write_key
    ON public.user_identifier_hmac_keys(identifier_type)
    WHERE key_state = 'write_active';

CREATE INDEX idx_user_identifier_hmac_keys_state
    ON public.user_identifier_hmac_keys(key_state, identifier_type);

-- Serialize identity-claim checks per identifier type. The caller MUST invoke
-- this inside the same transaction, before checking all read-active digests
-- and before inserting user_identifiers/user_identifier_digests.
CREATE OR REPLACE FUNCTION public.lock_user_identifier_type(p_identifier_type TEXT)
RETURNS VOID
LANGUAGE plpgsql
AS $$
BEGIN
    IF p_identifier_type IS NULL OR NULLIF(BTRIM(p_identifier_type), '') IS NULL THEN
        RAISE EXCEPTION 'identifier_type must be a non-empty value';
    END IF;

    PERFORM pg_advisory_xact_lock(
        hashtextextended('honarestan:user-identifier:' || LOWER(BTRIM(p_identifier_type)), 0)
    );
END;
$$;
