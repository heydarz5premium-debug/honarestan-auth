
-- =========================================================
-- 001_create_identity_tables
-- Central identity and credentials
-- PostgreSQL
-- =========================================================

CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- 1. USERS
CREATE TABLE users (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    status VARCHAR(20) NOT NULL DEFAULT 'active',

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    disabled_at TIMESTAMPTZ,
    disabled_by UUID,
    disable_reason TEXT,

    CONSTRAINT chk_users_status
        CHECK (status IN ('active', 'suspended', 'disabled')),

    CONSTRAINT chk_users_disabled_state
        CHECK (
            (status = 'disabled' AND disabled_at IS NOT NULL)
            OR
            (status <> 'disabled' AND disabled_at IS NULL)
        ),

    CONSTRAINT chk_users_disable_reason
        CHECK (
            status <> 'disabled'
            OR NULLIF(BTRIM(disable_reason), '') IS NOT NULL
        ),

    CONSTRAINT fk_users_disabled_by
        FOREIGN KEY (disabled_by)
        REFERENCES users(id)
        ON DELETE RESTRICT
);

CREATE INDEX idx_users_status
    ON users(status);

CREATE INDEX idx_users_created_at
    ON users(created_at);


-- 2. USER IDENTIFIERS
CREATE TABLE user_identifiers (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    user_id UUID NOT NULL,
    identifier_type VARCHAR(30) NOT NULL,

    encrypted_value BYTEA NOT NULL,
    encryption_key_version SMALLINT NOT NULL,

    is_primary BOOLEAN NOT NULL DEFAULT FALSE,
    is_verified BOOLEAN NOT NULL DEFAULT FALSE,
    verified_at TIMESTAMPTZ,

    status VARCHAR(20) NOT NULL DEFAULT 'active',

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT fk_user_identifiers_user
        FOREIGN KEY (user_id)
        REFERENCES users(id)
        ON DELETE RESTRICT,

    CONSTRAINT uq_user_identifiers_id_type
        UNIQUE (id, identifier_type),

    CONSTRAINT chk_user_identifiers_type
        CHECK (LENGTH(BTRIM(identifier_type)) > 0),

    CONSTRAINT chk_user_identifiers_key_version
        CHECK (encryption_key_version > 0),

    CONSTRAINT chk_user_identifiers_status
        CHECK (status IN ('active', 'revoked')),

    CONSTRAINT chk_user_identifiers_verified
        CHECK (
            (is_verified = TRUE AND verified_at IS NOT NULL)
            OR
            (is_verified = FALSE AND verified_at IS NULL)
        )
);

CREATE UNIQUE INDEX uq_user_identifiers_primary
    ON user_identifiers(user_id, identifier_type)
    WHERE is_primary = TRUE AND status = 'active';

CREATE INDEX idx_user_identifiers_user
    ON user_identifiers(user_id);

CREATE INDEX idx_user_identifiers_status
    ON user_identifiers(status);


-- 3. USER IDENTIFIER DIGESTS
CREATE TABLE user_identifier_digests (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    identifier_id UUID NOT NULL,
    identifier_type VARCHAR(30) NOT NULL,

    hmac_key_version SMALLINT NOT NULL,
    digest BYTEA NOT NULL,

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT fk_identifier_digests_identifier
        FOREIGN KEY (identifier_id, identifier_type)
        REFERENCES user_identifiers(id, identifier_type)
        ON DELETE CASCADE,

    CONSTRAINT uq_identifier_digest_version
        UNIQUE (identifier_id, hmac_key_version),

    CONSTRAINT uq_identifier_digest_lookup
        UNIQUE (identifier_type, hmac_key_version, digest),

    CONSTRAINT chk_identifier_digest_key_version
        CHECK (hmac_key_version > 0),

    CONSTRAINT chk_identifier_digest_length
        CHECK (octet_length(digest) = 32)
);

CREATE INDEX idx_identifier_digests_identifier
    ON user_identifier_digests(identifier_id);


-- 4. USER CREDENTIALS
CREATE TABLE user_credentials (
    user_id UUID PRIMARY KEY,

    password_hash TEXT NOT NULL,
    must_change_password BOOLEAN NOT NULL DEFAULT FALSE,

    password_changed_at TIMESTAMPTZ,
    password_updated_by UUID,

    password_version INTEGER NOT NULL DEFAULT 1,

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT fk_user_credentials_user
        FOREIGN KEY (user_id)
        REFERENCES users(id)
        ON DELETE RESTRICT,

    CONSTRAINT fk_user_credentials_updated_by
        FOREIGN KEY (password_updated_by)
        REFERENCES users(id)
        ON DELETE RESTRICT,

    CONSTRAINT chk_user_credentials_password_version
        CHECK (password_version > 0),

    CONSTRAINT chk_user_credentials_password_hash
        CHECK (LENGTH(password_hash) > 0)
);


-- 5. USER PROFILES
CREATE TABLE user_profiles (
    user_id UUID PRIMARY KEY,

    first_name VARCHAR(100),
    last_name VARCHAR(100),
    father_name VARCHAR(100),

    birth_date DATE,
    gender VARCHAR(20),

    avatar_path TEXT,

    email VARCHAR(254),
    mobile VARCHAR(30),

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT fk_user_profiles_user
        FOREIGN KEY (user_id)
        REFERENCES users(id)
        ON DELETE RESTRICT,

    CONSTRAINT chk_user_profiles_gender
        CHECK (
            gender IS NULL
            OR gender IN ('male', 'female', 'unspecified')
        )
);


-- =========================================================
-- END OF MIGRATION
-- =========================================================
