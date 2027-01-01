-- Migration 010: School code, school rejection and suspension actors.
-- Existing school-code global unique index is retained.

ALTER TABLE public.schools
    ADD COLUMN suspended_by UUID,
    ADD COLUMN rejected_at TIMESTAMPTZ,
    ADD COLUMN rejected_by UUID,
    ADD COLUMN rejection_reason TEXT;

ALTER TABLE public.schools
    ADD CONSTRAINT fk_schools_suspended_by
        FOREIGN KEY (suspended_by)
        REFERENCES public.users(id)
        ON UPDATE RESTRICT ON DELETE RESTRICT,
    ADD CONSTRAINT fk_schools_rejected_by
        FOREIGN KEY (rejected_by)
        REFERENCES public.users(id)
        ON UPDATE RESTRICT ON DELETE RESTRICT;

ALTER TABLE public.schools
    DROP CONSTRAINT chk_schools_code,
    ADD CONSTRAINT chk_schools_code
        CHECK (school_code ~ '^[0123456789]{8}$');

ALTER TABLE public.schools
    DROP CONSTRAINT chk_schools_status,
    ADD CONSTRAINT chk_schools_status
        CHECK (status IN ('pending', 'active', 'suspended', 'inactive', 'rejected'));

ALTER TABLE public.schools
    DROP CONSTRAINT chk_schools_suspension,
    ADD CONSTRAINT chk_schools_suspension
        CHECK (
            (
                status = 'suspended'
                AND suspended_at IS NOT NULL
                AND suspended_by IS NOT NULL
                AND NULLIF(BTRIM(suspension_reason), '') IS NOT NULL
            )
            OR
            (
                status <> 'suspended'
                AND suspended_at IS NULL
                AND suspended_by IS NULL
                AND suspension_reason IS NULL
            )
        ),
    ADD CONSTRAINT chk_schools_rejection
        CHECK (
            (
                status = 'rejected'
                AND rejected_at IS NOT NULL
                AND rejected_by IS NOT NULL
                AND NULLIF(BTRIM(rejection_reason), '') IS NOT NULL
                AND approved_by IS NULL
                AND approved_at IS NULL
            )
            OR
            (
                status <> 'rejected'
                AND rejected_at IS NULL
                AND rejected_by IS NULL
                AND rejection_reason IS NULL
            )
        );

CREATE INDEX idx_schools_suspended_by
    ON public.schools (suspended_by)
    WHERE suspended_by IS NOT NULL;

CREATE INDEX idx_schools_rejected_by
    ON public.schools (rejected_by)
    WHERE rejected_by IS NOT NULL;

-- Membership suspension actor is independent from the approval/removal actor.
ALTER TABLE public.school_memberships
    ADD COLUMN suspended_by UUID;

ALTER TABLE public.school_memberships
    ADD CONSTRAINT fk_school_memberships_suspended_by
        FOREIGN KEY (suspended_by)
        REFERENCES public.users(id)
        ON UPDATE RESTRICT ON DELETE RESTRICT,
    ADD CONSTRAINT chk_school_memberships_suspension_actor
        CHECK (
            (status = 'suspended' AND suspended_by IS NOT NULL)
            OR
            (status <> 'suspended' AND suspended_by IS NULL)
        );

CREATE INDEX idx_school_memberships_suspended_by
    ON public.school_memberships (suspended_by)
    WHERE suspended_by IS NOT NULL;
