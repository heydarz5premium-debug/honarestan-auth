
-- =========================================================
-- Migration 006
-- Create immutable audit events table
-- PostgreSQL 18
-- =========================================================

-- ---------------------------------------------------------
-- 1. Audit Events
-- ---------------------------------------------------------

CREATE TABLE public.audit_events
(
    id BIGINT GENERATED ALWAYS AS IDENTITY,

    event_uuid UUID NOT NULL
        DEFAULT gen_random_uuid(),

    event_type VARCHAR(100) NOT NULL,

    action VARCHAR(30) NOT NULL,

    actor_type VARCHAR(20) NOT NULL,

    actor_user_id UUID,

    actor_membership_id UUID,

    actor_service VARCHAR(100),

    school_id UUID,

    session_id UUID,

    target_type VARCHAR(100),

    target_id UUID,

    target_user_id UUID,

    changes JSONB NOT NULL
        DEFAULT '{}'::JSONB,

    metadata JSONB NOT NULL
        DEFAULT '{}'::JSONB,

    reason TEXT,

    source VARCHAR(30) NOT NULL,

    request_id UUID,

    correlation_id UUID,

    ip_address INET,

    user_agent TEXT,

    created_at TIMESTAMPTZ NOT NULL
        DEFAULT CURRENT_TIMESTAMP,

    -- Primary key
    CONSTRAINT pk_audit_events
        PRIMARY KEY (id),

    -- Public event identifier
    CONSTRAINT uq_audit_events_event_uuid
        UNIQUE (event_uuid),

    -- Actor type
    CONSTRAINT chk_audit_events_actor_type
        CHECK (
            actor_type IN (
                'user',
                'system',
                'service'
            )
        ),

    -- Actor consistency
    CONSTRAINT chk_audit_events_actor_consistency
        CHECK (
            (
                actor_type = 'user'
                AND actor_user_id IS NOT NULL
                AND actor_service IS NULL
            )
            OR
            (
                actor_type = 'system'
                AND actor_user_id IS NULL
                AND actor_membership_id IS NULL
                AND actor_service IS NULL
            )
            OR
            (
                actor_type = 'service'
                AND actor_user_id IS NULL
                AND actor_membership_id IS NULL
                AND NULLIF(BTRIM(actor_service), '') IS NOT NULL
            )
        ),

    -- Membership consistency
    CONSTRAINT chk_audit_events_membership_consistency
        CHECK (
            actor_membership_id IS NULL
            OR (
                actor_user_id IS NOT NULL
                AND school_id IS NOT NULL
                AND actor_type = 'user'
            )
        ),

    -- Action values
    CONSTRAINT chk_audit_events_action
        CHECK (
            action IN (
                'create',
                'update',
                'delete',
                'restore',
                'approve',
                'reject',
                'assign',
                'revoke',
                'suspend',
                'activate',
                'export',
                'import',
                'login',
                'logout',
                'other'
            )
        ),

    -- Source values
    CONSTRAINT chk_audit_events_source
        CHECK (
            source IN (
                'api',
                'admin_panel',
                'background_job',
                'system_job',
                'import',
                'integration'
            )
        ),

    -- Event type must not be blank
    CONSTRAINT chk_audit_events_event_type
        CHECK (
            NULLIF(BTRIM(event_type), '') IS NOT NULL
        ),

    -- Actor service length and content
    CONSTRAINT chk_audit_events_actor_service
        CHECK (
            actor_service IS NULL
            OR NULLIF(BTRIM(actor_service), '') IS NOT NULL
        ),

    -- Target type and target ID consistency
    CONSTRAINT chk_audit_events_target_consistency
        CHECK (
            (
                target_type IS NULL
                AND target_id IS NULL
            )
            OR
            (
                NULLIF(BTRIM(target_type), '') IS NOT NULL
                AND target_id IS NOT NULL
            )
        ),

    -- Target user is optional, but cannot be a blank concept
    -- (UUID type already guarantees a valid identifier.)

    -- Changes must be a JSON object
    CONSTRAINT chk_audit_events_changes_object
        CHECK (
            JSONB_TYPEOF(changes) = 'object'
        ),

    -- Metadata must be a JSON object
    CONSTRAINT chk_audit_events_metadata_object
        CHECK (
            JSONB_TYPEOF(metadata) = 'object'
        ),

    -- Reason must not be blank when supplied
    CONSTRAINT chk_audit_events_reason
        CHECK (
            reason IS NULL
            OR NULLIF(BTRIM(reason), '') IS NOT NULL
        ),

    -- User agent must not be blank when supplied
    CONSTRAINT chk_audit_events_user_agent
        CHECK (
            user_agent IS NULL
            OR NULLIF(BTRIM(user_agent), '') IS NOT NULL
        ),

    -- Session must belong to the recorded actor
    CONSTRAINT chk_audit_events_session_actor
        CHECK (
            session_id IS NULL
            OR (
                actor_user_id IS NOT NULL
                AND actor_type = 'user'
            )
        ),

    -- Foreign keys
    CONSTRAINT fk_audit_events_actor
        FOREIGN KEY (actor_user_id)
        REFERENCES public.users(id)
        ON DELETE RESTRICT,

    CONSTRAINT fk_audit_events_membership
        FOREIGN KEY (actor_membership_id)
        REFERENCES public.school_memberships(id)
        ON DELETE RESTRICT,

    CONSTRAINT fk_audit_events_school
        FOREIGN KEY (school_id)
        REFERENCES public.schools(id)
        ON DELETE RESTRICT,

    CONSTRAINT fk_audit_events_session_actor
        FOREIGN KEY (session_id, actor_user_id)
        REFERENCES public.user_sessions(id, user_id)
        ON DELETE RESTRICT,

    CONSTRAINT fk_audit_events_target_user
        FOREIGN KEY (target_user_id)
        REFERENCES public.users(id)
        ON DELETE RESTRICT
);

-- ---------------------------------------------------------
-- 2. Indexes
-- ---------------------------------------------------------

CREATE INDEX idx_audit_events_created
    ON public.audit_events (created_at DESC);

CREATE INDEX idx_audit_events_actor_created
    ON public.audit_events (
        actor_user_id,
        created_at DESC
    )
    WHERE actor_user_id IS NOT NULL;

CREATE INDEX idx_audit_events_school_created
    ON public.audit_events (
        school_id,
        created_at DESC
    )
    WHERE school_id IS NOT NULL;

CREATE INDEX idx_audit_events_target
    ON public.audit_events (
        target_type,
        target_id,
        created_at DESC
    )
    WHERE target_type IS NOT NULL;

CREATE INDEX idx_audit_events_target_user_created
    ON public.audit_events (
        target_user_id,
        created_at DESC
    )
    WHERE target_user_id IS NOT NULL;

CREATE INDEX idx_audit_events_event_type_created
    ON public.audit_events (
        event_type,
        created_at DESC
    );

CREATE INDEX idx_audit_events_action_created
    ON public.audit_events (
        action,
        created_at DESC
    );

CREATE INDEX idx_audit_events_session_created
    ON public.audit_events (
        session_id,
        created_at DESC
    )
    WHERE session_id IS NOT NULL;

CREATE INDEX idx_audit_events_request_id
    ON public.audit_events (request_id)
    WHERE request_id IS NOT NULL;

CREATE INDEX idx_audit_events_correlation_id
    ON public.audit_events (correlation_id)
    WHERE correlation_id IS NOT NULL;

-- ---------------------------------------------------------
-- 3. Immutable Audit Function
-- ---------------------------------------------------------

CREATE OR REPLACE FUNCTION public.prevent_audit_event_modification()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $function$
BEGIN
    RAISE EXCEPTION
        'Audit events are immutable. Operation % is not allowed.',
        TG_OP
        USING ERRCODE = '55000';

    RETURN NULL;
END;
$function$;

-- ---------------------------------------------------------
-- 4. Prevent UPDATE and DELETE
-- ---------------------------------------------------------

CREATE TRIGGER trg_prevent_audit_events_update_delete
BEFORE UPDATE OR DELETE
ON public.audit_events
FOR EACH ROW
EXECUTE FUNCTION public.prevent_audit_event_modification();

-- ---------------------------------------------------------
-- 5. Prevent TRUNCATE
-- ---------------------------------------------------------

CREATE TRIGGER trg_prevent_audit_events_truncate
BEFORE TRUNCATE
ON public.audit_events
FOR EACH STATEMENT
EXECUTE FUNCTION public.prevent_audit_event_modification();

-- =========================================================
-- End of Migration 006
-- =========================================================
