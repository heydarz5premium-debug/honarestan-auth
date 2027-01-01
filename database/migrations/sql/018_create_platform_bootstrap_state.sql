-- Migration 018
-- One-time platform bootstrap state and system-role ownership registry.

DO $$
DECLARE
    active_admin_count BIGINT;
BEGIN
    SELECT COUNT(*) INTO active_admin_count
      FROM public.platform_user_roles pur
      JOIN public.roles r
        ON r.id = pur.role_id
       AND r.scope_type = pur.scope_type
      JOIN public.users u ON u.id = pur.user_id
     WHERE pur.status = 'active'
       AND pur.scope_type = 'platform'
       AND r.scope_type = 'platform'
       AND r.status = 'active'
       AND LOWER(r.code) = 'platform_super_admin'
       AND u.status = 'active';

    IF active_admin_count > 1 THEN
        RAISE EXCEPTION
          'Migration 018 aborted: multiple active platform super administrators exist. Manual reconciliation is required.';
    END IF;
END;
$$;

CREATE TABLE public.platform_bootstrap_state (
    id SMALLINT PRIMARY KEY DEFAULT 1,
    is_completed BOOLEAN NOT NULL DEFAULT FALSE,
    completed_by UUID,
    completed_at TIMESTAMPTZ,
    bootstrap_token_hash BYTEA,
    bootstrap_token_expires_at TIMESTAMPTZ,
    bootstrap_token_consumed_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT chk_platform_bootstrap_singleton CHECK (id = 1),
    CONSTRAINT fk_platform_bootstrap_completed_by
      FOREIGN KEY (completed_by) REFERENCES public.users(id) ON DELETE RESTRICT,
    CONSTRAINT chk_platform_bootstrap_token_hash
      CHECK (bootstrap_token_hash IS NULL OR octet_length(bootstrap_token_hash) = 32),
    CONSTRAINT chk_platform_bootstrap_state
      CHECK (
        (
          is_completed = FALSE
          AND completed_by IS NULL
          AND completed_at IS NULL
          AND (
            (bootstrap_token_hash IS NULL
             AND bootstrap_token_expires_at IS NULL
             AND bootstrap_token_consumed_at IS NULL)
            OR
            (bootstrap_token_hash IS NOT NULL
             AND bootstrap_token_expires_at IS NOT NULL
             AND bootstrap_token_consumed_at IS NULL)
          )
        )
        OR
        (
          is_completed = TRUE
          AND completed_by IS NOT NULL
          AND completed_at IS NOT NULL
          AND bootstrap_token_hash IS NULL
          AND bootstrap_token_expires_at IS NULL
          AND bootstrap_token_consumed_at IS NOT NULL
        )
      )
);

INSERT INTO public.platform_bootstrap_state (
    id, is_completed, completed_by, completed_at,
    bootstrap_token_consumed_at
)
SELECT
    1, TRUE, pur.user_id, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP
FROM public.platform_user_roles pur
JOIN public.roles r
  ON r.id = pur.role_id
 AND r.scope_type = pur.scope_type
JOIN public.users u ON u.id = pur.user_id
WHERE pur.status = 'active'
  AND pur.scope_type = 'platform'
  AND r.scope_type = 'platform'
  AND r.status = 'active'
  AND LOWER(r.code) = 'platform_super_admin'
  AND u.status = 'active'
ON CONFLICT (id) DO NOTHING;

INSERT INTO public.platform_bootstrap_state (id, is_completed)
VALUES (1, FALSE)
ON CONFLICT (id) DO NOTHING;

CREATE TABLE public.system_role_ownership (
    role_id UUID PRIMARY KEY,
    created_by_migration VARCHAR(150) NOT NULL,
    recorded_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT fk_system_role_ownership_role
      FOREIGN KEY (role_id) REFERENCES public.roles(id) ON DELETE RESTRICT,
    CONSTRAINT chk_system_role_ownership_migration
      CHECK (NULLIF(BTRIM(created_by_migration), '') IS NOT NULL)
);

CREATE INDEX idx_system_role_ownership_migration
  ON public.system_role_ownership (created_by_migration);
