-- Migration 017
-- Registration rate-limit buckets. HMAC key material is never stored here.

CREATE TABLE public.registration_rate_limit_buckets (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    limit_type VARCHAR(20) NOT NULL,
    key_version SMALLINT NOT NULL,
    subject_digest BYTEA NOT NULL,
    window_started_at TIMESTAMPTZ NOT NULL,
    window_seconds INTEGER NOT NULL,
    request_count BIGINT NOT NULL DEFAULT 0,
    blocked_until TIMESTAMPTZ,
    expires_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT uq_registration_rate_limit_bucket
      UNIQUE (limit_type, key_version, subject_digest, window_started_at),
    CONSTRAINT chk_registration_rate_limit_type
      CHECK (limit_type IN ('ip', 'national_id', 'mobile')),
    CONSTRAINT chk_registration_rate_limit_key_version CHECK (key_version > 0),
    CONSTRAINT chk_registration_rate_limit_digest CHECK (octet_length(subject_digest) = 32),
    CONSTRAINT chk_registration_rate_limit_window CHECK (window_seconds > 0),
    CONSTRAINT chk_registration_rate_limit_count CHECK (request_count >= 0),
    CONSTRAINT chk_registration_rate_limit_expiry CHECK (expires_at > window_started_at),
    CONSTRAINT chk_registration_rate_limit_block
      CHECK (blocked_until IS NULL OR blocked_until > window_started_at)
);

CREATE INDEX idx_registration_rate_limit_expiry
  ON public.registration_rate_limit_buckets (expires_at);

CREATE INDEX idx_registration_rate_limit_blocked
  ON public.registration_rate_limit_buckets (blocked_until)
  WHERE blocked_until IS NOT NULL;

CREATE INDEX idx_registration_rate_limit_subject
  ON public.registration_rate_limit_buckets (limit_type, key_version, subject_digest);
