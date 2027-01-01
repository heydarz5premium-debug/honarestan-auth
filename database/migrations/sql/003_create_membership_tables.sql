
-- =========================================================
-- Migration 003
-- School Memberships and Membership Requests
-- PostgreSQL
-- =========================================================

-- =========================================================
-- 1. school_memberships
-- =========================================================

CREATE TABLE school_memberships (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    user_id UUID NOT NULL,
    school_id UUID NOT NULL,

    status VARCHAR(20) NOT NULL DEFAULT 'active',

    joined_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    approved_by UUID,
    approved_at TIMESTAMPTZ,

    suspended_at TIMESTAMPTZ,
    suspension_reason TEXT,

    removed_at TIMESTAMPTZ,
    removed_by UUID,
    removal_reason TEXT,

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT uq_school_memberships_user_school
        UNIQUE (user_id, school_id),

    CONSTRAINT uq_school_memberships_id_school
        UNIQUE (id, school_id),

    CONSTRAINT uq_school_memberships_id_school_user
        UNIQUE (id, school_id, user_id),

    CONSTRAINT fk_school_memberships_user
        FOREIGN KEY (user_id)
        REFERENCES users (id)
        ON DELETE RESTRICT,

    CONSTRAINT fk_school_memberships_school
        FOREIGN KEY (school_id)
        REFERENCES schools (id)
        ON DELETE RESTRICT,

    CONSTRAINT fk_school_memberships_approved_by
        FOREIGN KEY (approved_by)
        REFERENCES users (id)
        ON DELETE RESTRICT,

    CONSTRAINT fk_school_memberships_removed_by
        FOREIGN KEY (removed_by)
        REFERENCES users (id)
        ON DELETE RESTRICT,

    CONSTRAINT chk_school_memberships_status
        CHECK (status IN ('active', 'suspended', 'removed')),

    CONSTRAINT chk_school_memberships_approval_pair
        CHECK (
            (approved_by IS NULL AND approved_at IS NULL)
            OR
            (approved_by IS NOT NULL AND approved_at IS NOT NULL)
        ),

    CONSTRAINT chk_school_memberships_state
        CHECK (
            (
                status = 'active'
                AND suspended_at IS NULL
                AND suspension_reason IS NULL
                AND removed_at IS NULL
                AND removed_by IS NULL
                AND removal_reason IS NULL
            )
            OR
            (
                status = 'suspended'
                AND suspended_at IS NOT NULL
                AND NULLIF(BTRIM(suspension_reason), '') IS NOT NULL
                AND removed_at IS NULL
                AND removed_by IS NULL
                AND removal_reason IS NULL
            )
            OR
            (
                status = 'removed'
                AND suspended_at IS NULL
                AND suspension_reason IS NULL
                AND removed_at IS NOT NULL
                AND removed_by IS NOT NULL
                AND NULLIF(BTRIM(removal_reason), '') IS NOT NULL
            )
        )
);

CREATE INDEX idx_school_memberships_user
    ON school_memberships (user_id);

CREATE INDEX idx_school_memberships_school_status
    ON school_memberships (school_id, status);

CREATE INDEX idx_school_memberships_approved_by
    ON school_memberships (approved_by)
    WHERE approved_by IS NOT NULL;


-- =========================================================
-- 2. membership_requests
-- =========================================================

CREATE TABLE membership_requests (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    user_id UUID NOT NULL,
    school_id UUID NOT NULL,

    membership_id UUID,

    status VARCHAR(20) NOT NULL DEFAULT 'pending',

    request_message TEXT,

    decided_by UUID,
    decision_actor_type VARCHAR(30),
    decided_at TIMESTAMPTZ,

    rejection_reason TEXT,

    cancelled_by UUID,
    cancelled_at TIMESTAMPTZ,

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT fk_membership_requests_user
        FOREIGN KEY (user_id)
        REFERENCES users (id)
        ON DELETE RESTRICT,

    CONSTRAINT fk_membership_requests_school
        FOREIGN KEY (school_id)
        REFERENCES schools (id)
        ON DELETE RESTRICT,

    CONSTRAINT fk_membership_requests_decided_by
        FOREIGN KEY (decided_by)
        REFERENCES users (id)
        ON DELETE RESTRICT,

    CONSTRAINT fk_membership_requests_cancelled_by
        FOREIGN KEY (cancelled_by)
        REFERENCES users (id)
        ON DELETE RESTRICT,

    CONSTRAINT fk_membership_requests_membership
        FOREIGN KEY (membership_id, school_id, user_id)
        REFERENCES school_memberships (id, school_id, user_id)
        ON DELETE RESTRICT,

    CONSTRAINT chk_membership_requests_status
        CHECK (
            status IN ('pending', 'approved', 'rejected', 'cancelled')
        ),

    CONSTRAINT chk_membership_requests_decision_actor_type
        CHECK (
            decision_actor_type IS NULL
            OR decision_actor_type IN (
                'platform_admin',
                'school_admin'
            )
        ),

    CONSTRAINT chk_membership_requests_state
        CHECK (
            (
                status = 'pending'
                AND membership_id IS NULL
                AND decided_by IS NULL
                AND decision_actor_type IS NULL
                AND decided_at IS NULL
                AND rejection_reason IS NULL
                AND cancelled_by IS NULL
                AND cancelled_at IS NULL
            )
            OR
            (
                status = 'approved'
                AND membership_id IS NOT NULL
                AND decided_by IS NOT NULL
                AND decision_actor_type IS NOT NULL
                AND decision_actor_type IN (
                    'platform_admin',
                    'school_admin'
                )
                AND decided_at IS NOT NULL
                AND rejection_reason IS NULL
                AND cancelled_by IS NULL
                AND cancelled_at IS NULL
            )
            OR
            (
                status = 'rejected'
                AND membership_id IS NULL
                AND decided_by IS NOT NULL
                AND decision_actor_type IS NOT NULL
                AND decision_actor_type IN (
                    'platform_admin',
                    'school_admin'
                )
                AND decided_at IS NOT NULL
                AND NULLIF(BTRIM(rejection_reason), '') IS NOT NULL
                AND cancelled_by IS NULL
                AND cancelled_at IS NULL
            )
            OR
            (
                status = 'cancelled'
                AND membership_id IS NULL
                AND decided_by IS NULL
                AND decision_actor_type IS NULL
                AND decided_at IS NULL
                AND rejection_reason IS NULL
                AND cancelled_by IS NOT NULL
                AND cancelled_at IS NOT NULL
            )
        )
);

CREATE UNIQUE INDEX uq_membership_requests_pending
    ON membership_requests (user_id, school_id)
    WHERE status = 'pending';

CREATE INDEX idx_membership_requests_user
    ON membership_requests (user_id, created_at DESC);

CREATE INDEX idx_membership_requests_school_status
    ON membership_requests (school_id, status, created_at DESC);

CREATE INDEX idx_membership_requests_decided_by
    ON membership_requests (decided_by)
    WHERE decided_by IS NOT NULL;


-- =========================================================
-- 3. membership_request_roles
-- =========================================================

CREATE TABLE membership_request_roles (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    request_id UUID NOT NULL,
    role_id UUID NOT NULL,

    requested_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT uq_membership_request_roles
        UNIQUE (request_id, role_id),

    CONSTRAINT fk_membership_request_roles_request
        FOREIGN KEY (request_id)
        REFERENCES membership_requests (id)
        ON DELETE CASCADE
);

CREATE INDEX idx_membership_request_roles_role
    ON membership_request_roles (role_id);


-- =========================================================
-- 4. membership_profiles
-- =========================================================

CREATE TABLE membership_profiles (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    membership_id UUID NOT NULL UNIQUE,

    internal_code VARCHAR(100),
    position_title VARCHAR(200),
    department VARCHAR(200),

    start_date DATE,
    end_date DATE,

    metadata JSONB NOT NULL DEFAULT '{}'::JSONB,

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT fk_membership_profiles_membership
        FOREIGN KEY (membership_id)
        REFERENCES school_memberships (id)
        ON DELETE RESTRICT,

    CONSTRAINT chk_membership_profiles_dates
        CHECK (
            start_date IS NULL
            OR end_date IS NULL
            OR end_date >= start_date
        ),

    CONSTRAINT chk_membership_profiles_metadata
        CHECK (JSONB_TYPEOF(metadata) = 'object')
);

CREATE INDEX idx_membership_profiles_internal_code
    ON membership_profiles (internal_code)
    WHERE internal_code IS NOT NULL;


-- =========================================================
-- 5. membership_history
-- =========================================================

CREATE TABLE membership_history (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    membership_id UUID NOT NULL,

    event_type VARCHAR(80) NOT NULL,

    old_status VARCHAR(20),
    new_status VARCHAR(20),

    actor_user_id UUID,
    actor_type VARCHAR(30) NOT NULL,

    reason TEXT,

    metadata JSONB NOT NULL DEFAULT '{}'::JSONB,

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT fk_membership_history_membership
        FOREIGN KEY (membership_id)
        REFERENCES school_memberships (id)
        ON DELETE RESTRICT,

    CONSTRAINT fk_membership_history_actor
        FOREIGN KEY (actor_user_id)
        REFERENCES users (id)
        ON DELETE RESTRICT,

    CONSTRAINT chk_membership_history_old_status
        CHECK (
            old_status IS NULL
            OR old_status IN ('active', 'suspended', 'removed')
        ),

    CONSTRAINT chk_membership_history_new_status
        CHECK (
            new_status IS NULL
            OR new_status IN ('active', 'suspended', 'removed')
        ),

    CONSTRAINT chk_membership_history_event_type
        CHECK (NULLIF(BTRIM(event_type), '') IS NOT NULL),

    CONSTRAINT chk_membership_history_actor_type
        CHECK (NULLIF(BTRIM(actor_type), '') IS NOT NULL),

    CONSTRAINT chk_membership_history_metadata
        CHECK (JSONB_TYPEOF(metadata) = 'object')
);

CREATE INDEX idx_membership_history_membership
    ON membership_history (membership_id, created_at DESC);

CREATE INDEX idx_membership_history_actor
    ON membership_history (actor_user_id, created_at DESC)
    WHERE actor_user_id IS NOT NULL;


-- =========================================================
-- 6. membership_request_decision_events
-- =========================================================

CREATE TABLE membership_request_decision_events (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    request_id UUID NOT NULL,

    actor_user_id UUID NOT NULL,

    actor_type VARCHAR(30) NOT NULL,

    attempted_decision VARCHAR(20) NOT NULL,

    result VARCHAR(20) NOT NULL,

    reason TEXT,

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT fk_membership_decision_events_request
        FOREIGN KEY (request_id)
        REFERENCES membership_requests (id)
        ON DELETE RESTRICT,

    CONSTRAINT fk_membership_decision_events_actor
        FOREIGN KEY (actor_user_id)
        REFERENCES users (id)
        ON DELETE RESTRICT,

    CONSTRAINT chk_membership_decision_events_actor_type
        CHECK (
            actor_type IN ('platform_admin', 'school_admin')
        ),

    CONSTRAINT chk_membership_decision_events_decision
        CHECK (
            attempted_decision IN ('approve', 'reject')
        ),

    CONSTRAINT chk_membership_decision_events_result
        CHECK (
            result IN ('accepted', 'ignored', 'denied')
        )
);

CREATE INDEX idx_membership_decision_events_request
    ON membership_request_decision_events (
        request_id,
        created_at DESC
    );

CREATE INDEX idx_membership_decision_events_actor
    ON membership_request_decision_events (
        actor_user_id,
        created_at DESC
    );


-- =========================================================
-- END OF MIGRATION 003
-- =========================================================
