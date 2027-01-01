-- ============================================================
-- Migration 005
-- Session Management and Authentication Security
-- PostgreSQL 18+
-- ============================================================

-- ============================================================
-- 1. USER SESSIONS
-- ============================================================

CREATE TABLE user_sessions (
    id UUID NOT NULL,

    user_id UUID NOT NULL,

    credential_version INTEGER NOT NULL,

    auth_method VARCHAR(30) NOT NULL,

    device_name VARCHAR(150),

    device_type VARCHAR(20) NOT NULL DEFAULT 'unknown',

    browser_name VARCHAR(100),

    browser_version VARCHAR(50),

    os_name VARCHAR(100),

    os_version VARCHAR(50),

    ip_address INET,

    last_ip_address INET,

    user_agent TEXT,

    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,

    last_activity_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,

    idle_expires_at TIMESTAMPTZ NOT NULL,

    expires_at TIMESTAMPTZ NOT NULL,

    revoked_at TIMESTAMPTZ,

    revoked_by UUID,

    revocation_reason VARCHAR(100),

    CONSTRAINT pk_user_sessions
        PRIMARY KEY (id),

    CONSTRAINT uq_user_sessions_id_user
        UNIQUE (id, user_id),

    CONSTRAINT fk_user_sessions_user
        FOREIGN KEY (user_id)
        REFERENCES users (id)
        ON DELETE RESTRICT,

    CONSTRAINT fk_user_sessions_revoked_by
        FOREIGN KEY (revoked_by)
        REFERENCES users (id)
        ON DELETE RESTRICT,

    CONSTRAINT chk_user_sessions_credential_version
        CHECK (credential_version >= 1),

    CONSTRAINT chk_user_sessions_auth_method
        CHECK (
            NULLIF(BTRIM(auth_method), '') IS NOT NULL
        ),

    CONSTRAINT chk_user_sessions_device_type
        CHECK (
            device_type IN (
                'desktop',
                'mobile',
                'tablet',
                'unknown'
            )
        ),

    CONSTRAINT chk_user_sessions_time_order
        CHECK (
            created_at <= last_activity_at
            AND idle_expires_at > created_at
            AND expires_at > created_at
            AND idle_expires_at <= expires_at
        ),

    CONSTRAINT chk_user_sessions_revocation
        CHECK (
            (
                revoked_at IS NULL
                AND revoked_by IS NULL
                AND revocation_reason IS NULL
            )
            OR
            (
                revoked_at IS NOT NULL
                AND NULLIF(BTRIM(revocation_reason), '') IS NOT NULL
            )
        )
);

CREATE INDEX idx_user_sessions_user_activity
    ON user_sessions (user_id, last_activity_at DESC);

CREATE INDEX idx_user_sessions_user_expiration
    ON user_sessions (user_id, expires_at);

CREATE INDEX idx_user_sessions_active
    ON user_sessions (user_id, idle_expires_at, expires_at)
    WHERE revoked_at IS NULL;

CREATE INDEX idx_user_sessions_revoked
    ON user_sessions (revoked_at)
    WHERE revoked_at IS NOT NULL;


-- ============================================================
-- 2. REFRESH TOKENS
-- ============================================================

CREATE TABLE refresh_tokens (
    id UUID NOT NULL,

    session_id UUID NOT NULL,

    family_id UUID NOT NULL,

    token_hash BYTEA NOT NULL,

    parent_token_id UUID,

    replaced_by_token_id UUID,

    issued_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,

    expires_at TIMESTAMPTZ NOT NULL,

    used_at TIMESTAMPTZ,

    revoked_at TIMESTAMPTZ,

    revocation_reason VARCHAR(100),

    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT pk_refresh_tokens
        PRIMARY KEY (id),

    CONSTRAINT uq_refresh_tokens_id_session_family
        UNIQUE (id, session_id, family_id),

    CONSTRAINT uq_refresh_tokens_token_hash
        UNIQUE (token_hash),

    CONSTRAINT fk_refresh_tokens_session
        FOREIGN KEY (session_id)
        REFERENCES user_sessions (id)
        ON DELETE RESTRICT,

    CONSTRAINT fk_refresh_tokens_parent
        FOREIGN KEY (
            parent_token_id,
            session_id,
            family_id
        )
        REFERENCES refresh_tokens (
            id,
            session_id,
            family_id
        )
        ON DELETE RESTRICT,

    CONSTRAINT fk_refresh_tokens_replaced_by
        FOREIGN KEY (
            replaced_by_token_id,
            session_id,
            family_id
        )
        REFERENCES refresh_tokens (
            id,
            session_id,
            family_id
        )
        ON DELETE RESTRICT,

    CONSTRAINT chk_refresh_tokens_hash_length
        CHECK (
            OCTET_LENGTH(token_hash) = 32
        ),

    CONSTRAINT chk_refresh_tokens_time_order
        CHECK (
            expires_at > issued_at
            AND created_at >= issued_at
            AND (
                used_at IS NULL
                OR used_at >= issued_at
            )
            AND (
                revoked_at IS NULL
                OR revoked_at >= issued_at
            )
        ),

    CONSTRAINT chk_refresh_tokens_not_self_referencing
        CHECK (
            (parent_token_id IS NULL OR parent_token_id <> id)
            AND
            (replaced_by_token_id IS NULL OR replaced_by_token_id <> id)
        ),

    CONSTRAINT chk_refresh_tokens_replacement
        CHECK (
            replaced_by_token_id IS NULL
            OR used_at IS NOT NULL
        ),

    CONSTRAINT chk_refresh_tokens_revocation
        CHECK (
            (
                revoked_at IS NULL
                AND revocation_reason IS NULL
            )
            OR
            (
                revoked_at IS NOT NULL
                AND NULLIF(BTRIM(revocation_reason), '') IS NOT NULL
            )
        )
);

CREATE INDEX idx_refresh_tokens_session
    ON refresh_tokens (session_id);

CREATE INDEX idx_refresh_tokens_family
    ON refresh_tokens (family_id);

CREATE INDEX idx_refresh_tokens_expiration
    ON refresh_tokens (expires_at);

CREATE INDEX idx_refresh_tokens_parent
    ON refresh_tokens (parent_token_id)
    WHERE parent_token_id IS NOT NULL;

CREATE INDEX idx_refresh_tokens_replaced_by
    ON refresh_tokens (replaced_by_token_id)
    WHERE replaced_by_token_id IS NOT NULL;

CREATE UNIQUE INDEX uq_refresh_tokens_active_session
    ON refresh_tokens (session_id)
    WHERE used_at IS NULL
      AND revoked_at IS NULL;


-- ============================================================
-- 3. LOGIN ATTEMPTS
-- ============================================================

CREATE TABLE login_attempts (
    id BIGINT GENERATED ALWAYS AS IDENTITY,

    user_id UUID,

    identifier_digest BYTEA NOT NULL,

    identifier_key_version SMALLINT NOT NULL,

    ip_address INET,

    user_agent TEXT,

    attempt_type VARCHAR(30) NOT NULL DEFAULT 'password_login',

    result VARCHAR(20) NOT NULL,

    failure_reason VARCHAR(100),

    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT pk_login_attempts
        PRIMARY KEY (id),

    CONSTRAINT fk_login_attempts_user
        FOREIGN KEY (user_id)
        REFERENCES users (id)
        ON DELETE RESTRICT,

    CONSTRAINT chk_login_attempts_digest_length
        CHECK (
            OCTET_LENGTH(identifier_digest) = 32
        ),

    CONSTRAINT chk_login_attempts_key_version
        CHECK (
            identifier_key_version >= 1
        ),

    CONSTRAINT chk_login_attempts_type
        CHECK (
            attempt_type IN (
                'password_login'
            )
        ),

    CONSTRAINT chk_login_attempts_result
        CHECK (
            result IN (
                'success',
                'failure',
                'blocked'
            )
        ),

    CONSTRAINT chk_login_attempts_failure_reason
        CHECK (
            (
                result = 'success'
                AND failure_reason IS NULL
            )
            OR
            (
                result IN ('failure', 'blocked')
                AND NULLIF(BTRIM(failure_reason), '') IS NOT NULL
            )
        )
);

CREATE INDEX idx_login_attempts_user_created
    ON login_attempts (user_id, created_at DESC);

CREATE INDEX idx_login_attempts_identifier_created
    ON login_attempts (
        identifier_digest,
        identifier_key_version,
        created_at DESC
    );

CREATE INDEX idx_login_attempts_ip_created
    ON login_attempts (ip_address, created_at DESC)
    WHERE ip_address IS NOT NULL;


-- ============================================================
-- 4. LOGIN RATE LIMITS
-- ============================================================

CREATE TABLE login_rate_limits (
    id UUID NOT NULL,

    subject_type VARCHAR(20) NOT NULL,

    subject_digest BYTEA NOT NULL,

    key_version SMALLINT NOT NULL,

    window_started_at TIMESTAMPTZ NOT NULL,

    attempt_count INTEGER NOT NULL DEFAULT 0,

    blocked_until TIMESTAMPTZ,

    last_attempt_at TIMESTAMPTZ NOT NULL,

    updated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT pk_login_rate_limits
        PRIMARY KEY (id),

    CONSTRAINT uq_login_rate_limits_subject
        UNIQUE (
            subject_type,
            subject_digest,
            key_version
        ),

    CONSTRAINT chk_login_rate_limits_subject_type
        CHECK (
            subject_type IN (
                'identifier',
                'ip'
            )
        ),

    CONSTRAINT chk_login_rate_limits_digest_length
        CHECK (
            OCTET_LENGTH(subject_digest) = 32
        ),

    CONSTRAINT chk_login_rate_limits_key_version
        CHECK (
            key_version >= 1
        ),

    CONSTRAINT chk_login_rate_limits_attempt_count
        CHECK (
            attempt_count >= 0
        ),

    CONSTRAINT chk_login_rate_limits_time_order
        CHECK (
            last_attempt_at >= window_started_at
            AND updated_at >= window_started_at
            AND (
                blocked_until IS NULL
                OR blocked_until > window_started_at
            )
        )
);

CREATE INDEX idx_login_rate_limits_blocked
    ON login_rate_limits (blocked_until)
    WHERE blocked_until IS NOT NULL;

CREATE INDEX idx_login_rate_limits_updated
    ON login_rate_limits (updated_at);


-- ============================================================
-- 5. SECURITY EVENTS
-- ============================================================

CREATE TABLE security_events (
    id BIGINT GENERATED ALWAYS AS IDENTITY,

    event_type VARCHAR(100) NOT NULL,

    severity VARCHAR(20) NOT NULL DEFAULT 'info',

    actor_user_id UUID,

    subject_user_id UUID,

    school_id UUID,

    session_id UUID,

    ip_address INET,

    user_agent TEXT,

    metadata JSONB NOT NULL DEFAULT '{}'::JSONB,

    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT pk_security_events
        PRIMARY KEY (id),

    CONSTRAINT fk_security_events_actor
        FOREIGN KEY (actor_user_id)
        REFERENCES users (id)
        ON DELETE RESTRICT,

    CONSTRAINT fk_security_events_subject
        FOREIGN KEY (subject_user_id)
        REFERENCES users (id)
        ON DELETE RESTRICT,

    CONSTRAINT fk_security_events_school
        FOREIGN KEY (school_id)
        REFERENCES schools (id)
        ON DELETE RESTRICT,

    CONSTRAINT fk_security_events_session_actor
        FOREIGN KEY (
            session_id,
            actor_user_id
        )
        REFERENCES user_sessions (
            id,
            user_id
        )
        ON DELETE RESTRICT,

    CONSTRAINT chk_security_events_type
        CHECK (
            NULLIF(BTRIM(event_type), '') IS NOT NULL
        ),

    CONSTRAINT chk_security_events_severity
        CHECK (
            severity IN (
                'info',
                'warning',
                'critical'
            )
        ),

    CONSTRAINT chk_security_events_metadata
        CHECK (
            JSONB_TYPEOF(metadata) = 'object'
        ),

    CONSTRAINT chk_security_events_session_actor
        CHECK (
            session_id IS NULL
            OR actor_user_id IS NOT NULL
        )
);

CREATE INDEX idx_security_events_subject_created
    ON security_events (subject_user_id, created_at DESC);

CREATE INDEX idx_security_events_actor_created
    ON security_events (actor_user_id, created_at DESC);

CREATE INDEX idx_security_events_type_created
    ON security_events (event_type, created_at DESC);

CREATE INDEX idx_security_events_school_created
    ON security_events (school_id, created_at DESC);

CREATE INDEX idx_security_events_session_created
    ON security_events (session_id, created_at DESC)
    WHERE session_id IS NOT NULL;

CREATE INDEX idx_security_events_severity_created
    ON security_events (severity, created_at DESC);


-- ============================================================
-- 6. SECURITY EVENTS IMMUTABILITY
-- ============================================================

CREATE OR REPLACE FUNCTION prevent_security_event_modification()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $function$
BEGIN
    RAISE EXCEPTION
        'Security events are immutable. Operation % is not allowed.',
        TG_OP
        USING ERRCODE = '55000';

    RETURN NULL;
END;
$function$;


CREATE TRIGGER trg_prevent_security_events_update_delete
BEFORE UPDATE OR DELETE
ON security_events
FOR EACH ROW
EXECUTE FUNCTION prevent_security_event_modification();


CREATE TRIGGER trg_prevent_security_events_truncate
BEFORE TRUNCATE
ON security_events
FOR EACH STATEMENT
EXECUTE FUNCTION prevent_security_event_modification();


-- ============================================================
-- END OF MIGRATION 005
-- ============================================================