-- Migration 015
-- Harden registration lifecycle and separate administrative review
-- from independent national-ID ownership verification.

DO $$
DECLARE
    legacy_approved_count BIGINT;
BEGIN
    SELECT COUNT(*) INTO legacy_approved_count
      FROM public.registration_requests
     WHERE status = 'approved';

    IF legacy_approved_count > 0 THEN
        RAISE EXCEPTION
          'Migration 015 aborted: % legacy approved registration request(s) require manual reconciliation before identity verification can be enforced.',
          legacy_approved_count;
    END IF;
END;
$$;

ALTER TABLE public.registration_requests
    ADD COLUMN expires_at TIMESTAMPTZ,
    ADD COLUMN expired_at TIMESTAMPTZ,
    ADD COLUMN cancelled_at TIMESTAMPTZ,
    ADD COLUMN cancelled_by UUID,
    ADD COLUMN cancellation_reason TEXT,
    ADD COLUMN admin_review_status VARCHAR(20) NOT NULL DEFAULT 'pending',
    ADD COLUMN admin_reviewed_by UUID,
    ADD COLUMN admin_reviewed_at TIMESTAMPTZ,
    ADD COLUMN admin_review_actor_type VARCHAR(30),
    ADD COLUMN identity_verification_status VARCHAR(20) NOT NULL DEFAULT 'pending',
    ADD COLUMN identity_verified_at TIMESTAMPTZ;

ALTER TABLE public.registration_requests
    ADD CONSTRAINT fk_registration_requests_cancelled_by
        FOREIGN KEY (cancelled_by) REFERENCES public.users(id) ON DELETE RESTRICT,
    ADD CONSTRAINT fk_registration_requests_admin_reviewed_by
        FOREIGN KEY (admin_reviewed_by) REFERENCES public.users(id) ON DELETE RESTRICT;

ALTER TABLE public.registration_requests
    DROP CONSTRAINT chk_registration_requests_status,
    DROP CONSTRAINT chk_registration_requests_state;

UPDATE public.registration_requests
   SET admin_review_status = 'rejected',
       admin_reviewed_by = decided_by,
       admin_reviewed_at = decided_at,
       admin_review_actor_type = decision_actor_type
 WHERE status = 'rejected';

UPDATE public.registration_requests
   SET expires_at = created_at + INTERVAL '48 hours'
 WHERE expires_at IS NULL;

UPDATE public.registration_requests
   SET status = 'expired',
       expired_at = GREATEST(CURRENT_TIMESTAMP, expires_at),
       national_id_encrypted = NULL,
       encryption_key_version = NULL,
       password_hash = NULL,
       updated_at = CURRENT_TIMESTAMP
 WHERE status = 'pending'
   AND expires_at <= CURRENT_TIMESTAMP;

DELETE FROM public.registration_request_digests AS d
 USING public.registration_requests AS r
 WHERE d.request_id = r.id
   AND r.status IN ('expired', 'rejected');

ALTER TABLE public.registration_requests
    ALTER COLUMN expires_at SET NOT NULL;

ALTER TABLE public.registration_requests
    ADD CONSTRAINT chk_registration_requests_status
        CHECK (status IN ('pending', 'approved', 'rejected', 'expired', 'cancelled')),
    ADD CONSTRAINT chk_registration_requests_admin_review_status
        CHECK (admin_review_status IN ('pending', 'approved', 'rejected')),
    ADD CONSTRAINT chk_registration_requests_identity_status
        CHECK (identity_verification_status IN ('pending', 'verified', 'failed')),
    ADD CONSTRAINT chk_registration_requests_admin_actor
        CHECK (admin_review_actor_type IS NULL OR
               admin_review_actor_type IN ('platform_admin', 'school_admin')),
    ADD CONSTRAINT chk_registration_requests_expiry
        CHECK (expires_at > created_at AND
               (expired_at IS NULL OR expired_at >= expires_at)),
    ADD CONSTRAINT chk_registration_requests_admin_review_fields
        CHECK (
          (admin_review_status = 'pending'
           AND admin_reviewed_by IS NULL
           AND admin_reviewed_at IS NULL
           AND admin_review_actor_type IS NULL)
          OR
          (admin_review_status IN ('approved', 'rejected')
           AND admin_reviewed_by IS NOT NULL
           AND admin_reviewed_at IS NOT NULL
           AND admin_review_actor_type IS NOT NULL)
        ),
    ADD CONSTRAINT chk_registration_requests_identity_fields
        CHECK (
          (identity_verification_status = 'verified' AND identity_verified_at IS NOT NULL)
          OR
          (identity_verification_status <> 'verified' AND identity_verified_at IS NULL)
        ),
    ADD CONSTRAINT chk_registration_requests_lifecycle_state
        CHECK (
          (
            status = 'pending'
            AND national_id_encrypted IS NOT NULL
            AND octet_length(national_id_encrypted) > 0
            AND encryption_key_version IS NOT NULL
            AND encryption_key_version > 0
            AND password_hash IS NOT NULL
            AND NULLIF(BTRIM(password_hash), '') IS NOT NULL
            AND created_user_id IS NULL
            AND decided_by IS NULL
            AND decision_actor_type IS NULL
            AND decided_at IS NULL
            AND rejection_reason IS NULL
            AND expired_at IS NULL
            AND cancelled_at IS NULL
            AND cancelled_by IS NULL
            AND cancellation_reason IS NULL
          )
          OR
          (
            status = 'approved'
            AND national_id_encrypted IS NULL
            AND encryption_key_version IS NULL
            AND password_hash IS NULL
            AND created_user_id IS NOT NULL
            AND admin_review_status = 'approved'
            AND identity_verification_status = 'verified'
            AND decided_by IS NOT NULL
            AND decision_actor_type IS NOT NULL
            AND decided_at IS NOT NULL
            AND rejection_reason IS NULL
            AND expired_at IS NULL
            AND cancelled_at IS NULL
            AND cancelled_by IS NULL
            AND cancellation_reason IS NULL
          )
          OR
          (
            status = 'rejected'
            AND national_id_encrypted IS NULL
            AND encryption_key_version IS NULL
            AND password_hash IS NULL
            AND created_user_id IS NULL
            AND admin_review_status = 'rejected'
            AND decided_by IS NOT NULL
            AND decision_actor_type IS NOT NULL
            AND decided_at IS NOT NULL
            AND NULLIF(BTRIM(rejection_reason), '') IS NOT NULL
            AND expired_at IS NULL
            AND cancelled_at IS NULL
            AND cancelled_by IS NULL
            AND cancellation_reason IS NULL
          )
          OR
          (
            status = 'expired'
            AND national_id_encrypted IS NULL
            AND encryption_key_version IS NULL
            AND password_hash IS NULL
            AND created_user_id IS NULL
            AND decided_by IS NULL
            AND decision_actor_type IS NULL
            AND decided_at IS NULL
            AND rejection_reason IS NULL
            AND expired_at IS NOT NULL
            AND cancelled_at IS NULL
            AND cancelled_by IS NULL
            AND cancellation_reason IS NULL
          )
          OR
          (
            status = 'cancelled'
            AND national_id_encrypted IS NULL
            AND encryption_key_version IS NULL
            AND password_hash IS NULL
            AND created_user_id IS NULL
            AND decided_by IS NULL
            AND decision_actor_type IS NULL
            AND decided_at IS NULL
            AND rejection_reason IS NULL
            AND expired_at IS NULL
            AND cancelled_at IS NOT NULL
            AND cancelled_by IS NOT NULL
            AND NULLIF(BTRIM(cancellation_reason), '') IS NOT NULL
          )
        );

CREATE INDEX idx_registration_requests_expiry
    ON public.registration_requests (expires_at)
    WHERE status = 'pending';

CREATE INDEX idx_registration_requests_admin_review
    ON public.registration_requests (school_id, admin_review_status, created_at DESC);

CREATE INDEX idx_registration_requests_identity_status
    ON public.registration_requests (identity_verification_status, expires_at);
