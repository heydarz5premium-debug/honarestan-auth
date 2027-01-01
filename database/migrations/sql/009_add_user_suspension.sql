-- Migration 009: Add independent user-account suspension metadata.
-- Existing disabled_* columns and constraints are intentionally preserved.

ALTER TABLE public.users
    ADD COLUMN suspended_at TIMESTAMPTZ,
    ADD COLUMN suspended_by UUID,
    ADD COLUMN suspension_reason TEXT;

ALTER TABLE public.users
    ADD CONSTRAINT chk_users_disabled_metadata_consistency
        CHECK (
            (
                status = 'disabled'
                AND disabled_at IS NOT NULL
                AND NULLIF(BTRIM(disable_reason), '') IS NOT NULL
            )
            OR
            (
                status <> 'disabled'
                AND disabled_at IS NULL
                AND disabled_by IS NULL
                AND disable_reason IS NULL
            )
        ),
    ADD CONSTRAINT fk_users_suspended_by
        FOREIGN KEY (suspended_by)
        REFERENCES public.users(id)
        ON UPDATE RESTRICT
        ON DELETE RESTRICT,
    ADD CONSTRAINT chk_users_suspension_state
        CHECK (
            (
                status = 'suspended'
                AND suspended_at IS NOT NULL
                AND suspended_by IS NOT NULL
                AND NULLIF(BTRIM(suspension_reason), '') IS NOT NULL
                AND disabled_at IS NULL
                AND disabled_by IS NULL
                AND disable_reason IS NULL
            )
            OR
            (
                status <> 'suspended'
                AND suspended_at IS NULL
                AND suspended_by IS NULL
                AND suspension_reason IS NULL
            )
        );

CREATE INDEX idx_users_suspended_by
    ON public.users (suspended_by)
    WHERE suspended_by IS NOT NULL;
