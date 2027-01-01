-- =========================================================
-- Migration 007
-- Add integrity constraints
-- PostgreSQL 18+
-- =========================================================


-- =========================================================
-- STEP 1: Preflight validation
-- هیچ تغییری قبل از بررسی داده‌های موجود انجام نمی‌شود.
-- =========================================================

DO $migration$
DECLARE
    invalid_count BIGINT;
    sample_ids TEXT;
BEGIN

    -- -----------------------------------------------------
    -- 1.1 Validate audit membership ownership
    -- -----------------------------------------------------

    SELECT COUNT(*)
    INTO invalid_count
    FROM public.audit_events ae
    WHERE ae.actor_membership_id IS NOT NULL
      AND NOT EXISTS (
          SELECT 1
          FROM public.school_memberships sm
          WHERE sm.id = ae.actor_membership_id
            AND sm.school_id = ae.school_id
            AND sm.user_id = ae.actor_user_id
      );

    IF invalid_count > 0 THEN

        SELECT STRING_AGG(x.id::TEXT, ', ')
        INTO sample_ids
        FROM (
            SELECT ae.id
            FROM public.audit_events ae
            WHERE ae.actor_membership_id IS NOT NULL
              AND NOT EXISTS (
                  SELECT 1
                  FROM public.school_memberships sm
                  WHERE sm.id = ae.actor_membership_id
                    AND sm.school_id = ae.school_id
                    AND sm.user_id = ae.actor_user_id
              )
            ORDER BY ae.id
            LIMIT 5
        ) x;

        RAISE EXCEPTION
            'Migration 007 aborted: % audit_events rows have inconsistent membership ownership. Sample audit IDs: %',
            invalid_count,
            COALESCE(sample_ids, 'unavailable')
        USING ERRCODE = '23503';

    END IF;


    -- -----------------------------------------------------
    -- 1.2 Validate requested membership roles
    -- -----------------------------------------------------

    SELECT COUNT(*)
    INTO invalid_count
    FROM public.membership_request_roles mrr
    LEFT JOIN public.roles r
        ON r.id = mrr.role_id
    WHERE r.id IS NULL
       OR r.scope_type IS DISTINCT FROM 'school';

    IF invalid_count > 0 THEN

        SELECT STRING_AGG(x.role_id, ', ')
        INTO sample_ids
        FROM (
            SELECT DISTINCT
                COALESCE(mrr.role_id::TEXT, '<NULL>') AS role_id
            FROM public.membership_request_roles mrr
            LEFT JOIN public.roles r
                ON r.id = mrr.role_id
            WHERE r.id IS NULL
               OR r.scope_type IS DISTINCT FROM 'school'
            LIMIT 5
        ) x;

        RAISE EXCEPTION
            'Migration 007 aborted: % membership_request_roles rows reference a missing or non-school role. Sample role IDs: %',
            invalid_count,
            COALESCE(sample_ids, 'unavailable')
        USING ERRCODE = '23503';

    END IF;

END;
$migration$;


-- =========================================================
-- STEP 2: Add composite FK to audit_events
-- =========================================================

ALTER TABLE public.audit_events
ADD CONSTRAINT fk_audit_events_actor_membership_owner
FOREIGN KEY (
    actor_membership_id,
    school_id,
    actor_user_id
)
REFERENCES public.school_memberships (
    id,
    school_id,
    user_id
)
ON UPDATE RESTRICT
ON DELETE RESTRICT
NOT VALID;


ALTER TABLE public.audit_events
VALIDATE CONSTRAINT fk_audit_events_actor_membership_owner;


-- =========================================================
-- STEP 3: Add role_scope_type to membership_request_roles
--
-- نوع ستون به‌صورت پویا از roles.scope_type گرفته می‌شود
-- تا نوع و محدودیت آن دقیقاً با ستون مرجع سازگار باشد.
-- =========================================================

DO $migration$
DECLARE
    scope_type_definition TEXT;
BEGIN

    SELECT format_type(a.atttypid, a.atttypmod)
    INTO scope_type_definition
    FROM pg_attribute a
    WHERE a.attrelid = 'public.roles'::REGCLASS
      AND a.attname = 'scope_type'
      AND a.attnum > 0
      AND NOT a.attisdropped;

    IF scope_type_definition IS NULL THEN
        RAISE EXCEPTION
            'Migration 007 aborted: public.roles.scope_type column was not found.';
    END IF;

    EXECUTE FORMAT(
        'ALTER TABLE public.membership_request_roles
         ADD COLUMN role_scope_type %s NOT NULL DEFAULT %L',
        scope_type_definition,
        'school'
    );

END;
$migration$;


-- =========================================================
-- STEP 4: Enforce school-only role scope
-- =========================================================

ALTER TABLE public.membership_request_roles
ADD CONSTRAINT chk_membership_request_roles_role_scope
CHECK (role_scope_type = 'school')
NOT VALID;


ALTER TABLE public.membership_request_roles
VALIDATE CONSTRAINT chk_membership_request_roles_role_scope;


-- =========================================================
-- STEP 5: Add composite FK to roles
-- =========================================================

ALTER TABLE public.membership_request_roles
ADD CONSTRAINT fk_membership_request_roles_role_scope
FOREIGN KEY (
    role_id,
    role_scope_type
)
REFERENCES public.roles (
    id,
    scope_type
)
ON UPDATE RESTRICT
ON DELETE RESTRICT
NOT VALID;


ALTER TABLE public.membership_request_roles
VALIDATE CONSTRAINT fk_membership_request_roles_role_scope;


-- =========================================================
-- END OF MIGRATION 007
-- =========================================================