-- Migration 016
-- Independent national-ID ownership verification infrastructure.

CREATE TABLE public.identity_verification_attempts (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    registration_request_id UUID NOT NULL,
    provider_code VARCHAR(60) NOT NULL,
    provider_reference VARCHAR(200),
    idempotency_key VARCHAR(128) NOT NULL,
    attempt_number INTEGER NOT NULL,
    status VARCHAR(20) NOT NULL DEFAULT 'initiated',
    expires_at TIMESTAMPTZ NOT NULL,
    verified_at TIMESTAMPTZ,
    finished_at TIMESTAMPTZ,
    failure_code VARCHAR(100),
    metadata JSONB NOT NULL DEFAULT '{}'::JSONB,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT fk_identity_attempt_registration_request
      FOREIGN KEY (registration_request_id)
      REFERENCES public.registration_requests(id) ON DELETE RESTRICT,
    CONSTRAINT uq_identity_attempt_id_request UNIQUE (id, registration_request_id),
    CONSTRAINT uq_identity_attempt_idempotency UNIQUE (registration_request_id, idempotency_key),
    CONSTRAINT uq_identity_attempt_number UNIQUE (registration_request_id, attempt_number),
    CONSTRAINT chk_identity_attempt_provider
      CHECK (NULLIF(BTRIM(provider_code), '') IS NOT NULL),
    CONSTRAINT chk_identity_attempt_idempotency
      CHECK (NULLIF(BTRIM(idempotency_key), '') IS NOT NULL),
    CONSTRAINT chk_identity_attempt_number CHECK (attempt_number > 0),
    CONSTRAINT chk_identity_attempt_status
      CHECK (status IN ('initiated', 'pending', 'verified', 'failed', 'expired', 'cancelled', 'provider_error')),
    CONSTRAINT chk_identity_attempt_metadata CHECK (JSONB_TYPEOF(metadata) = 'object'),
    CONSTRAINT chk_identity_attempt_terminal_state
      CHECK (
        (status IN ('initiated', 'pending') AND verified_at IS NULL AND finished_at IS NULL)
        OR
        (status = 'verified' AND verified_at IS NOT NULL AND finished_at IS NOT NULL)
        OR
        (status IN ('failed', 'expired', 'cancelled', 'provider_error')
         AND verified_at IS NULL AND finished_at IS NOT NULL)
      )
);

CREATE UNIQUE INDEX uq_identity_attempt_provider_reference
  ON public.identity_verification_attempts (provider_code, provider_reference)
  WHERE provider_reference IS NOT NULL;

CREATE UNIQUE INDEX uq_identity_attempt_one_active
  ON public.identity_verification_attempts (registration_request_id)
  WHERE status IN ('initiated', 'pending');

CREATE INDEX idx_identity_attempt_request_created
  ON public.identity_verification_attempts (registration_request_id, created_at DESC);

CREATE INDEX idx_identity_attempt_expiry
  ON public.identity_verification_attempts (expires_at)
  WHERE status IN ('initiated', 'pending');


CREATE TABLE public.identity_verification_events (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    attempt_id UUID NOT NULL,
    provider_code VARCHAR(60) NOT NULL,
    provider_event_id VARCHAR(200),
    fingerprint_key_version SMALLINT NOT NULL,
    event_fingerprint BYTEA NOT NULL,
    event_type VARCHAR(100) NOT NULL,
    processing_status VARCHAR(20) NOT NULL DEFAULT 'received',
    signature_verified BOOLEAN NOT NULL DEFAULT FALSE,
    received_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    processed_at TIMESTAMPTZ,
    metadata JSONB NOT NULL DEFAULT '{}'::JSONB,

    CONSTRAINT fk_identity_event_attempt
      FOREIGN KEY (attempt_id)
      REFERENCES public.identity_verification_attempts(id) ON DELETE RESTRICT,
    CONSTRAINT uq_identity_event_provider_fingerprint
      UNIQUE (provider_code, fingerprint_key_version, event_fingerprint),
    CONSTRAINT chk_identity_event_provider
      CHECK (NULLIF(BTRIM(provider_code), '') IS NOT NULL),
    CONSTRAINT chk_identity_event_type
      CHECK (NULLIF(BTRIM(event_type), '') IS NOT NULL),
    CONSTRAINT chk_identity_event_fingerprint_version CHECK (fingerprint_key_version > 0),
    CONSTRAINT chk_identity_event_fingerprint_length CHECK (octet_length(event_fingerprint) = 32),
    CONSTRAINT chk_identity_event_processing_status
      CHECK (processing_status IN ('received', 'processed', 'rejected')),
    CONSTRAINT chk_identity_event_processed_state
      CHECK (
        (processing_status = 'received' AND processed_at IS NULL)
        OR
        (processing_status = 'processed' AND processed_at IS NOT NULL AND signature_verified = TRUE)
        OR
        (processing_status = 'rejected' AND processed_at IS NOT NULL)
      ),
    CONSTRAINT chk_identity_event_metadata CHECK (JSONB_TYPEOF(metadata) = 'object')
);

CREATE UNIQUE INDEX uq_identity_event_provider_event_id
  ON public.identity_verification_events (provider_code, provider_event_id)
  WHERE provider_event_id IS NOT NULL;

CREATE INDEX idx_identity_event_attempt_received
  ON public.identity_verification_events (attempt_id, received_at DESC);

-- The mobile number is collected at verification initiation and stored only
-- as an authenticated-encryption envelope. It is not part of the public
-- registration payload and is never persisted as plaintext.
ALTER TABLE public.registration_requests
  ADD COLUMN mobile_encrypted BYTEA,
  ADD COLUMN mobile_encryption_key_version SMALLINT,
  ADD COLUMN verification_challenge_hash BYTEA,
  ADD COLUMN identity_verification_attempt_id UUID;

ALTER TABLE public.registration_requests
  ADD CONSTRAINT chk_registration_request_verification_challenge
  CHECK (
    verification_challenge_hash IS NULL
    OR octet_length(verification_challenge_hash) = 32
  );

ALTER TABLE public.registration_requests
  ADD CONSTRAINT chk_registration_request_mobile_encryption
  CHECK (
    (mobile_encrypted IS NULL AND mobile_encryption_key_version IS NULL)
    OR
    (mobile_encrypted IS NOT NULL
      AND octet_length(mobile_encrypted) > 0
      AND mobile_encryption_key_version IS NOT NULL
      AND mobile_encryption_key_version > 0)
  );

ALTER TABLE public.registration_requests
  ADD CONSTRAINT chk_registration_request_mobile_lifecycle
    CHECK (
      status = 'pending'
      OR (mobile_encrypted IS NULL AND mobile_encryption_key_version IS NULL)
    ),
  ADD CONSTRAINT chk_registration_request_challenge_lifecycle
    CHECK (
      status = 'pending'
      OR verification_challenge_hash IS NULL
    );

ALTER TABLE public.registration_requests
  ADD CONSTRAINT fk_registration_request_verified_attempt
  FOREIGN KEY (identity_verification_attempt_id, id)
  REFERENCES public.identity_verification_attempts (id, registration_request_id)
  ON DELETE RESTRICT;

ALTER TABLE public.registration_requests
  DROP CONSTRAINT chk_registration_requests_identity_fields;

ALTER TABLE public.registration_requests
  ADD CONSTRAINT chk_registration_requests_identity_fields
  CHECK (
    (identity_verification_status = 'verified'
      AND identity_verified_at IS NOT NULL
      AND identity_verification_attempt_id IS NOT NULL)
    OR
    (identity_verification_status <> 'verified'
      AND identity_verified_at IS NULL
      AND identity_verification_attempt_id IS NULL)
  );
