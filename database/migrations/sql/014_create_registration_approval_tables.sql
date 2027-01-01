-- Migration 014: pending registration requests, isolated from permanent identities.
-- Pending national IDs are encrypted and HMAC-indexed in request-only tables.
-- They are NOT inserted into user_identifiers until an authorized reviewer approves.

CREATE TABLE public.registration_requests (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    school_id UUID NOT NULL,

    national_id_encrypted BYTEA,
    encryption_key_version SMALLINT,
    password_hash TEXT,

    first_name VARCHAR(100),
    last_name VARCHAR(100),

    status VARCHAR(20) NOT NULL DEFAULT 'pending',

    created_user_id UUID,
    decided_by UUID,
    decision_actor_type VARCHAR(30),
    decided_at TIMESTAMPTZ,
    rejection_reason TEXT,

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT fk_registration_requests_school
        FOREIGN KEY (school_id) REFERENCES public.schools(id) ON DELETE RESTRICT,
    CONSTRAINT fk_registration_requests_created_user
        FOREIGN KEY (created_user_id) REFERENCES public.users(id) ON DELETE RESTRICT,
    CONSTRAINT fk_registration_requests_decided_by
        FOREIGN KEY (decided_by) REFERENCES public.users(id) ON DELETE RESTRICT,

    CONSTRAINT chk_registration_requests_status
        CHECK (status IN ('pending', 'approved', 'rejected')),
    CONSTRAINT chk_registration_requests_decision_actor
        CHECK (
            decision_actor_type IS NULL
            OR decision_actor_type IN ('platform_admin', 'school_admin')
        ),
    CONSTRAINT chk_registration_requests_state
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
            )
            OR
            (
                status = 'approved'
                AND national_id_encrypted IS NULL
                AND encryption_key_version IS NULL
                AND password_hash IS NULL
                AND created_user_id IS NOT NULL
                AND decided_by IS NOT NULL
                AND decision_actor_type IS NOT NULL
                AND decision_actor_type IN ('platform_admin', 'school_admin')
                AND decided_at IS NOT NULL
                AND rejection_reason IS NULL
            )
            OR
            (
                status = 'rejected'
                AND national_id_encrypted IS NULL
                AND encryption_key_version IS NULL
                AND password_hash IS NULL
                AND created_user_id IS NULL
                AND decided_by IS NOT NULL
                AND decision_actor_type IS NOT NULL
                AND decision_actor_type IN ('platform_admin', 'school_admin')
                AND decided_at IS NOT NULL
                AND NULLIF(BTRIM(rejection_reason), '') IS NOT NULL
            )
        )
);

CREATE INDEX idx_registration_requests_school_status_created
    ON public.registration_requests (school_id, status, created_at DESC);
CREATE INDEX idx_registration_requests_status_created
    ON public.registration_requests (status, created_at DESC);
CREATE UNIQUE INDEX uq_registration_requests_created_user
    ON public.registration_requests (created_user_id)
    WHERE created_user_id IS NOT NULL;

CREATE TABLE public.registration_request_digests (
    request_id UUID NOT NULL,
    identifier_type VARCHAR(30) NOT NULL DEFAULT 'national_id',
    hmac_key_version SMALLINT NOT NULL,
    digest BYTEA NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT pk_registration_request_digests
        PRIMARY KEY (request_id, hmac_key_version),
    CONSTRAINT uq_registration_request_digest_lookup
        UNIQUE (identifier_type, hmac_key_version, digest),
    CONSTRAINT fk_registration_request_digests_request
        FOREIGN KEY (request_id)
        REFERENCES public.registration_requests(id) ON DELETE CASCADE,
    CONSTRAINT fk_registration_request_digests_key
        FOREIGN KEY (identifier_type, hmac_key_version)
        REFERENCES public.user_identifier_hmac_keys(identifier_type, key_version)
        ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT chk_registration_request_digest_type
        CHECK (identifier_type = 'national_id'),
    CONSTRAINT chk_registration_request_digest_version
        CHECK (hmac_key_version > 0),
    CONSTRAINT chk_registration_request_digest_length
        CHECK (octet_length(digest) = 32)
);

CREATE INDEX idx_registration_request_digests_request
    ON public.registration_request_digests (request_id);

CREATE TABLE public.registration_request_roles (
    request_id UUID NOT NULL,
    role_id UUID NOT NULL,
    scope_type VARCHAR(20) NOT NULL DEFAULT 'school',
    requested_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT pk_registration_request_roles
        PRIMARY KEY (request_id, role_id),
    CONSTRAINT chk_registration_request_roles_scope
        CHECK (scope_type = 'school'),
    CONSTRAINT fk_registration_request_roles_request
        FOREIGN KEY (request_id)
        REFERENCES public.registration_requests(id) ON DELETE CASCADE,
    CONSTRAINT fk_registration_request_roles_role
        FOREIGN KEY (role_id, scope_type)
        REFERENCES public.roles(id, scope_type) ON DELETE RESTRICT
);

CREATE INDEX idx_registration_request_roles_role
    ON public.registration_request_roles (role_id);

-- Canonical reviewer roles used by the approval API. Assignment of the
-- platform role to the initial trusted administrator remains a bootstrap task.
INSERT INTO public.roles (
    code, name, scope_type, is_system, is_assignable, status
)
VALUES
    ('platform_super_admin', 'مدیر ارشد', 'platform', TRUE, FALSE, 'active'),
    ('school_admin', 'مدیر هنرستان', 'school', TRUE, FALSE, 'active')
ON CONFLICT DO NOTHING;

DO $$
BEGIN
    IF EXISTS (
        SELECT 1 FROM public.roles
        WHERE LOWER(code) = 'platform_super_admin'
          AND (scope_type <> 'platform' OR status <> 'active' OR is_system IS NOT TRUE OR is_assignable IS NOT FALSE)
    ) THEN
        RAISE EXCEPTION 'platform_super_admin must be an active, protected, non-assignable platform role.';
    END IF;

    IF EXISTS (
        SELECT 1 FROM public.roles
        WHERE LOWER(code) = 'school_admin'
          AND (scope_type <> 'school' OR status <> 'active' OR is_system IS NOT TRUE OR is_assignable IS NOT FALSE)
    ) THEN
        RAISE EXCEPTION 'school_admin must be an active, protected, non-assignable school role.';
    END IF;
END;
$$;
