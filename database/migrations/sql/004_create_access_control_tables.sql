
-- =========================================================
-- Migration 004
-- Roles, Permissions and Access Scopes
-- PostgreSQL 18
-- =========================================================

-- =========================================================
-- 1. ROLES
-- =========================================================

CREATE TABLE roles (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    code VARCHAR(100) NOT NULL,
    name VARCHAR(150) NOT NULL,
    description TEXT,

    scope_type VARCHAR(20) NOT NULL,

    is_system BOOLEAN NOT NULL DEFAULT FALSE,
    is_assignable BOOLEAN NOT NULL DEFAULT TRUE,

    status VARCHAR(20) NOT NULL DEFAULT 'active',

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT uq_roles_id_scope
        UNIQUE (id, scope_type),

    CONSTRAINT chk_roles_code
        CHECK (code = BTRIM(code) AND code <> ''),

    CONSTRAINT chk_roles_name
        CHECK (NULLIF(BTRIM(name), '') IS NOT NULL),

    CONSTRAINT chk_roles_scope_type
        CHECK (scope_type IN ('platform', 'school')),

    CONSTRAINT chk_roles_status
        CHECK (status IN ('active', 'inactive'))
);

CREATE UNIQUE INDEX uq_roles_code_ci
    ON roles (LOWER(code));

CREATE INDEX idx_roles_scope_status
    ON roles (scope_type, status);

CREATE INDEX idx_roles_system
    ON roles (is_system)
    WHERE is_system = TRUE;


-- =========================================================
-- 2. PERMISSIONS
-- =========================================================

CREATE TABLE permissions (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    code VARCHAR(150) NOT NULL,
    name VARCHAR(150) NOT NULL,

    module VARCHAR(100) NOT NULL,
    resource VARCHAR(100) NOT NULL,
    action VARCHAR(50) NOT NULL,

    description TEXT,

    scope_type VARCHAR(20) NOT NULL,

    is_system BOOLEAN NOT NULL DEFAULT FALSE,

    status VARCHAR(20) NOT NULL DEFAULT 'active',

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT uq_permissions_id_scope
        UNIQUE (id, scope_type),

    CONSTRAINT chk_permissions_code
        CHECK (code = BTRIM(code) AND code <> ''),

    CONSTRAINT chk_permissions_name
        CHECK (NULLIF(BTRIM(name), '') IS NOT NULL),

    CONSTRAINT chk_permissions_module
        CHECK (NULLIF(BTRIM(module), '') IS NOT NULL),

    CONSTRAINT chk_permissions_resource
        CHECK (NULLIF(BTRIM(resource), '') IS NOT NULL),

    CONSTRAINT chk_permissions_action
        CHECK (NULLIF(BTRIM(action), '') IS NOT NULL),

    CONSTRAINT chk_permissions_scope_type
        CHECK (scope_type IN ('platform', 'school')),

    CONSTRAINT chk_permissions_status
        CHECK (status IN ('active', 'inactive'))
);

CREATE UNIQUE INDEX uq_permissions_code_ci
    ON permissions (LOWER(code));

CREATE INDEX idx_permissions_scope_status
    ON permissions (scope_type, status);

CREATE INDEX idx_permissions_module_resource
    ON permissions (module, resource);


-- =========================================================
-- 3. ROLE PERMISSIONS
-- =========================================================

CREATE TABLE role_permissions (
    role_id UUID NOT NULL,
    permission_id UUID NOT NULL,

    scope_type VARCHAR(20) NOT NULL,

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT pk_role_permissions
        PRIMARY KEY (role_id, permission_id),

    CONSTRAINT chk_role_permissions_scope
        CHECK (scope_type IN ('platform', 'school')),

    CONSTRAINT fk_role_permissions_role
        FOREIGN KEY (role_id, scope_type)
        REFERENCES roles (id, scope_type)
        ON DELETE RESTRICT,

    CONSTRAINT fk_role_permissions_permission
        FOREIGN KEY (permission_id, scope_type)
        REFERENCES permissions (id, scope_type)
        ON DELETE RESTRICT
);

CREATE INDEX idx_role_permissions_permission
    ON role_permissions (permission_id);


-- =========================================================
-- 4. PLATFORM USER ROLES
-- =========================================================

CREATE TABLE platform_user_roles (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    user_id UUID NOT NULL,
    role_id UUID NOT NULL,

    scope_type VARCHAR(20) NOT NULL DEFAULT 'platform',

    assigned_by UUID,
    assigned_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    assignment_source VARCHAR(20) NOT NULL DEFAULT 'admin',

    status VARCHAR(20) NOT NULL DEFAULT 'active',

    revoked_by UUID,
    revoked_at TIMESTAMPTZ,

    CONSTRAINT chk_platform_user_roles_scope
        CHECK (scope_type = 'platform'),

    CONSTRAINT chk_platform_user_roles_source_type
        CHECK (
            assignment_source IN ('admin', 'system_bootstrap')
        ),

    CONSTRAINT chk_platform_user_roles_source
        CHECK (
            (
                assignment_source = 'admin'
                AND assigned_by IS NOT NULL
            )
            OR
            (
                assignment_source = 'system_bootstrap'
                AND assigned_by IS NULL
            )
        ),

    CONSTRAINT chk_platform_user_roles_status
        CHECK (status IN ('active', 'revoked')),

    CONSTRAINT chk_platform_user_roles_revocation
        CHECK (
            (
                status = 'active'
                AND revoked_by IS NULL
                AND revoked_at IS NULL
            )
            OR
            (
                status = 'revoked'
                AND revoked_by IS NOT NULL
                AND revoked_at IS NOT NULL
            )
        ),

    CONSTRAINT fk_platform_user_roles_user
        FOREIGN KEY (user_id)
        REFERENCES users (id)
        ON DELETE RESTRICT,

    CONSTRAINT fk_platform_user_roles_role
        FOREIGN KEY (role_id, scope_type)
        REFERENCES roles (id, scope_type)
        ON DELETE RESTRICT,

    CONSTRAINT fk_platform_user_roles_assigned_by
        FOREIGN KEY (assigned_by)
        REFERENCES users (id)
        ON DELETE RESTRICT,

    CONSTRAINT fk_platform_user_roles_revoked_by
        FOREIGN KEY (revoked_by)
        REFERENCES users (id)
        ON DELETE RESTRICT
);

CREATE UNIQUE INDEX uq_platform_user_roles_active
    ON platform_user_roles (user_id, role_id)
    WHERE status = 'active';

CREATE INDEX idx_platform_user_roles_role
    ON platform_user_roles (role_id);

CREATE INDEX idx_platform_user_roles_assigned_by
    ON platform_user_roles (assigned_by)
    WHERE assigned_by IS NOT NULL;


-- =========================================================
-- 5. MEMBERSHIP ROLES
-- =========================================================

CREATE TABLE membership_roles (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    membership_id UUID NOT NULL,
    school_id UUID NOT NULL,

    role_id UUID NOT NULL,

    scope_type VARCHAR(20) NOT NULL DEFAULT 'school',

    scope_mode VARCHAR(20) NOT NULL DEFAULT 'all_school',

    assigned_by UUID NOT NULL,
    assigned_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    status VARCHAR(20) NOT NULL DEFAULT 'active',

    revoked_by UUID,
    revoked_at TIMESTAMPTZ,
    revocation_reason TEXT,

    CONSTRAINT uq_membership_roles_id_school
        UNIQUE (id, school_id),

    CONSTRAINT chk_membership_roles_scope_type
        CHECK (scope_type = 'school'),

    CONSTRAINT chk_membership_roles_scope_mode
        CHECK (scope_mode IN ('all_school', 'selected')),

    CONSTRAINT chk_membership_roles_status
        CHECK (status IN ('active', 'revoked')),

    CONSTRAINT chk_membership_roles_revocation
        CHECK (
            (
                status = 'active'
                AND revoked_by IS NULL
                AND revoked_at IS NULL
                AND revocation_reason IS NULL
            )
            OR
            (
                status = 'revoked'
                AND revoked_by IS NOT NULL
                AND revoked_at IS NOT NULL
                AND NULLIF(BTRIM(revocation_reason), '') IS NOT NULL
            )
        ),

    CONSTRAINT fk_membership_roles_membership
        FOREIGN KEY (membership_id, school_id)
        REFERENCES school_memberships (id, school_id)
        ON DELETE RESTRICT,

    CONSTRAINT fk_membership_roles_role
        FOREIGN KEY (role_id, scope_type)
        REFERENCES roles (id, scope_type)
        ON DELETE RESTRICT,

    CONSTRAINT fk_membership_roles_assigned_by
        FOREIGN KEY (assigned_by)
        REFERENCES users (id)
        ON DELETE RESTRICT,

    CONSTRAINT fk_membership_roles_revoked_by
        FOREIGN KEY (revoked_by)
        REFERENCES users (id)
        ON DELETE RESTRICT
);

CREATE UNIQUE INDEX uq_membership_roles_active
    ON membership_roles (membership_id, role_id)
    WHERE status = 'active';

CREATE INDEX idx_membership_roles_school
    ON membership_roles (school_id, status);

CREATE INDEX idx_membership_roles_role
    ON membership_roles (role_id);

CREATE INDEX idx_membership_roles_assigned_by
    ON membership_roles (assigned_by);


-- =========================================================
-- 6. MEMBERSHIP PERMISSIONS
-- =========================================================

CREATE TABLE membership_permissions (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    membership_id UUID NOT NULL,
    school_id UUID NOT NULL,

    permission_id UUID NOT NULL,

    scope_type VARCHAR(20) NOT NULL DEFAULT 'school',

    effect VARCHAR(10) NOT NULL,

    scope_mode VARCHAR(20) NOT NULL DEFAULT 'all_school',

    assigned_by UUID NOT NULL,
    assigned_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    expires_at TIMESTAMPTZ,

    reason TEXT NOT NULL,

    status VARCHAR(20) NOT NULL DEFAULT 'active',

    revoked_by UUID,
    revoked_at TIMESTAMPTZ,

    CONSTRAINT uq_membership_permissions_id_school
        UNIQUE (id, school_id),

    CONSTRAINT chk_membership_permissions_scope_type
        CHECK (scope_type = 'school'),

    CONSTRAINT chk_membership_permissions_effect
        CHECK (effect IN ('allow', 'deny')),

    CONSTRAINT chk_membership_permissions_scope_mode
        CHECK (scope_mode IN ('all_school', 'selected')),

    CONSTRAINT chk_membership_permissions_status
        CHECK (status IN ('active', 'revoked')),

    CONSTRAINT chk_membership_permissions_reason
        CHECK (NULLIF(BTRIM(reason), '') IS NOT NULL),

    CONSTRAINT chk_membership_permissions_expiration
        CHECK (
            expires_at IS NULL
            OR expires_at > assigned_at
        ),

    CONSTRAINT chk_membership_permissions_revocation
        CHECK (
            (
                status = 'active'
                AND revoked_by IS NULL
                AND revoked_at IS NULL
            )
            OR
            (
                status = 'revoked'
                AND revoked_by IS NOT NULL
                AND revoked_at IS NOT NULL
            )
        ),

    CONSTRAINT fk_membership_permissions_membership
        FOREIGN KEY (membership_id, school_id)
        REFERENCES school_memberships (id, school_id)
        ON DELETE RESTRICT,

    CONSTRAINT fk_membership_permissions_permission
        FOREIGN KEY (permission_id, scope_type)
        REFERENCES permissions (id, scope_type)
        ON DELETE RESTRICT,

    CONSTRAINT fk_membership_permissions_assigned_by
        FOREIGN KEY (assigned_by)
        REFERENCES users (id)
        ON DELETE RESTRICT,

    CONSTRAINT fk_membership_permissions_revoked_by
        FOREIGN KEY (revoked_by)
        REFERENCES users (id)
        ON DELETE RESTRICT
);

CREATE UNIQUE INDEX uq_membership_permissions_active
    ON membership_permissions (membership_id, permission_id)
    WHERE status = 'active';

CREATE INDEX idx_membership_permissions_school
    ON membership_permissions (school_id, status);

CREATE INDEX idx_membership_permissions_permission
    ON membership_permissions (permission_id);

CREATE INDEX idx_membership_permissions_expiration
    ON membership_permissions (expires_at)
    WHERE status = 'active'
      AND expires_at IS NOT NULL;


-- =========================================================
-- 7. SCOPE NODES
-- =========================================================

CREATE TABLE scope_nodes (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    school_id UUID NOT NULL,

    parent_id UUID,

    node_type VARCHAR(50) NOT NULL,

    resource_type VARCHAR(50),
    resource_id UUID,

    name VARCHAR(200) NOT NULL,

    status VARCHAR(20) NOT NULL DEFAULT 'active',

    metadata JSONB NOT NULL DEFAULT '{}'::JSONB,

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT uq_scope_nodes_id_school
        UNIQUE (id, school_id),

    CONSTRAINT fk_scope_nodes_school
        FOREIGN KEY (school_id)
        REFERENCES schools (id)
        ON DELETE RESTRICT,

    CONSTRAINT fk_scope_nodes_parent
        FOREIGN KEY (parent_id, school_id)
        REFERENCES scope_nodes (id, school_id)
        ON DELETE RESTRICT,

    CONSTRAINT chk_scope_nodes_type
        CHECK (NULLIF(BTRIM(node_type), '') IS NOT NULL),

    CONSTRAINT chk_scope_nodes_name
        CHECK (NULLIF(BTRIM(name), '') IS NOT NULL),

    CONSTRAINT chk_scope_nodes_status
        CHECK (status IN ('active', 'inactive')),

    CONSTRAINT chk_scope_nodes_metadata
        CHECK (JSONB_TYPEOF(metadata) = 'object'),

    CONSTRAINT chk_scope_nodes_resource_pair
        CHECK (
            (
                resource_id IS NULL
                AND resource_type IS NULL
            )
            OR
            (
                resource_id IS NOT NULL
                AND NULLIF(BTRIM(resource_type), '') IS NOT NULL
            )
        )
);

CREATE INDEX idx_scope_nodes_school_parent
    ON scope_nodes (school_id, parent_id);

CREATE INDEX idx_scope_nodes_school_type
    ON scope_nodes (school_id, node_type);

CREATE INDEX idx_scope_nodes_school_status
    ON scope_nodes (school_id, status);

CREATE INDEX idx_scope_nodes_resource
    ON scope_nodes (resource_type, resource_id)
    WHERE resource_id IS NOT NULL;


-- =========================================================
-- 8. MEMBERSHIP ROLE SCOPES
-- =========================================================

CREATE TABLE membership_role_scopes (
    membership_role_id UUID NOT NULL,

    school_id UUID NOT NULL,

    scope_node_id UUID NOT NULL,

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT pk_membership_role_scopes
        PRIMARY KEY (membership_role_id, scope_node_id),

    CONSTRAINT fk_membership_role_scopes_role
        FOREIGN KEY (membership_role_id, school_id)
        REFERENCES membership_roles (id, school_id)
        ON DELETE RESTRICT,

    CONSTRAINT fk_membership_role_scopes_node
        FOREIGN KEY (scope_node_id, school_id)
        REFERENCES scope_nodes (id, school_id)
        ON DELETE RESTRICT
);

CREATE INDEX idx_membership_role_scopes_node
    ON membership_role_scopes (scope_node_id, school_id);


-- =========================================================
-- 9. MEMBERSHIP PERMISSION SCOPES
-- =========================================================

CREATE TABLE membership_permission_scopes (
    membership_permission_id UUID NOT NULL,

    school_id UUID NOT NULL,

    scope_node_id UUID NOT NULL,

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT pk_membership_permission_scopes
        PRIMARY KEY (membership_permission_id, scope_node_id),

    CONSTRAINT fk_membership_permission_scopes_permission
        FOREIGN KEY (membership_permission_id, school_id)
        REFERENCES membership_permissions (id, school_id)
        ON DELETE RESTRICT,

    CONSTRAINT fk_membership_permission_scopes_node
        FOREIGN KEY (scope_node_id, school_id)
        REFERENCES scope_nodes (id, school_id)
        ON DELETE RESTRICT
);

CREATE INDEX idx_membership_permission_scopes_node
    ON membership_permission_scopes (scope_node_id, school_id);


-- =========================================================
-- PROTECTION: SYSTEM ROLES
-- =========================================================

CREATE OR REPLACE FUNCTION protect_system_role()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        IF OLD.is_system THEN
            RAISE EXCEPTION
                'System roles cannot be deleted.';
        END IF;

        RETURN OLD;
    END IF;

    IF OLD.is_system AND (
        NEW.code IS DISTINCT FROM OLD.code
        OR NEW.scope_type IS DISTINCT FROM OLD.scope_type
        OR NEW.is_system IS DISTINCT FROM OLD.is_system
        OR NEW.is_assignable IS DISTINCT FROM OLD.is_assignable
        OR NEW.status IS DISTINCT FROM OLD.status
    ) THEN
        RAISE EXCEPTION
            'Protected system role attributes cannot be changed.';
    END IF;

    RETURN NEW;
END;
$$;

CREATE TRIGGER trg_protect_system_roles
BEFORE UPDATE OR DELETE ON roles
FOR EACH ROW
EXECUTE FUNCTION protect_system_role();


-- =========================================================
-- PROTECTION: SYSTEM PERMISSIONS
-- =========================================================

CREATE OR REPLACE FUNCTION protect_system_permission()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        IF OLD.is_system THEN
            RAISE EXCEPTION
                'System permissions cannot be deleted.';
        END IF;

        RETURN OLD;
    END IF;

    IF OLD.is_system AND (
        NEW.code IS DISTINCT FROM OLD.code
        OR NEW.scope_type IS DISTINCT FROM OLD.scope_type
        OR NEW.is_system IS DISTINCT FROM OLD.is_system
        OR NEW.status IS DISTINCT FROM OLD.status
    ) THEN
        RAISE EXCEPTION
            'Protected system permission attributes cannot be changed.';
    END IF;

    RETURN NEW;
END;
$$;

CREATE TRIGGER trg_protect_system_permissions
BEFORE UPDATE OR DELETE ON permissions
FOR EACH ROW
EXECUTE FUNCTION protect_system_permission();


-- =========================================================
-- PROTECTION: SCOPE NODE CYCLES
-- =========================================================

CREATE OR REPLACE FUNCTION prevent_scope_node_cycle()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
DECLARE
    v_cycle BOOLEAN;
BEGIN
    IF NEW.parent_id IS NULL THEN
        RETURN NEW;
    END IF;

    IF NEW.parent_id = NEW.id THEN
        RAISE EXCEPTION
            'A scope node cannot be its own parent.';
    END IF;

    WITH RECURSIVE ancestors AS (
        SELECT id, parent_id
        FROM scope_nodes
        WHERE id = NEW.parent_id
          AND school_id = NEW.school_id

        UNION ALL

        SELECT parent.id, parent.parent_id
        FROM scope_nodes AS parent
        INNER JOIN ancestors AS child
            ON parent.id = child.parent_id
        WHERE parent.school_id = NEW.school_id
    )
    SELECT EXISTS (
        SELECT 1
        FROM ancestors
        WHERE id = NEW.id
    )
    INTO v_cycle;

    IF v_cycle THEN
        RAISE EXCEPTION
            'Circular scope hierarchy is not allowed.';
    END IF;

    RETURN NEW;
END;
$$;

CREATE TRIGGER trg_prevent_scope_node_cycle
BEFORE INSERT OR UPDATE OF parent_id, school_id
ON scope_nodes
FOR EACH ROW
EXECUTE FUNCTION prevent_scope_node_cycle();


-- =========================================================
-- DEFERRED VALIDATION: MEMBERSHIP ROLE SCOPES
-- =========================================================

CREATE OR REPLACE FUNCTION validate_membership_role_scope_mode()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
DECLARE
    v_ids UUID[] := ARRAY[]::UUID[];
    v_id UUID;
    v_mode VARCHAR(20);
    v_has_scopes BOOLEAN;
BEGIN
    IF TG_TABLE_NAME = 'membership_roles' THEN

        IF TG_OP = 'DELETE' THEN
            v_ids := ARRAY[OLD.id];
        ELSE
            v_ids := ARRAY[NEW.id];
        END IF;

    ELSE

        IF TG_OP <> 'INSERT' THEN
            v_ids := array_append(
                v_ids,
                OLD.membership_role_id
            );
        END IF;

        IF TG_OP <> 'DELETE' THEN
            v_ids := array_append(
                v_ids,
                NEW.membership_role_id
            );
        END IF;

    END IF;

    FOREACH v_id IN ARRAY v_ids
    LOOP
        SELECT scope_mode
        INTO v_mode
        FROM membership_roles
        WHERE id = v_id;

        IF NOT FOUND THEN
            CONTINUE;
        END IF;

        SELECT EXISTS (
            SELECT 1
            FROM membership_role_scopes
            WHERE membership_role_id = v_id
        )
        INTO v_has_scopes;

        IF v_mode = 'all_school' AND v_has_scopes THEN
            RAISE EXCEPTION
                'all_school membership roles cannot have selected scopes.';
        END IF;

        IF v_mode = 'selected' AND NOT v_has_scopes THEN
            RAISE EXCEPTION
                'selected membership roles must have at least one scope.';
        END IF;
    END LOOP;

    RETURN NULL;
END;
$$;

CREATE CONSTRAINT TRIGGER trg_validate_membership_role_scope_mode
AFTER INSERT OR UPDATE OR DELETE
ON membership_roles
DEFERRABLE INITIALLY DEFERRED
FOR EACH ROW
EXECUTE FUNCTION validate_membership_role_scope_mode();

CREATE CONSTRAINT TRIGGER trg_validate_membership_role_scope_links
AFTER INSERT OR UPDATE OR DELETE
ON membership_role_scopes
DEFERRABLE INITIALLY DEFERRED
FOR EACH ROW
EXECUTE FUNCTION validate_membership_role_scope_mode();


-- =========================================================
-- DEFERRED VALIDATION: MEMBERSHIP PERMISSION SCOPES
-- =========================================================

CREATE OR REPLACE FUNCTION validate_membership_permission_scope_mode()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
DECLARE
    v_ids UUID[] := ARRAY[]::UUID[];
    v_id UUID;
    v_mode VARCHAR(20);
    v_has_scopes BOOLEAN;
BEGIN
    IF TG_TABLE_NAME = 'membership_permissions' THEN

        IF TG_OP = 'DELETE' THEN
            v_ids := ARRAY[OLD.id];
        ELSE
            v_ids := ARRAY[NEW.id];
        END IF;

    ELSE

        IF TG_OP <> 'INSERT' THEN
            v_ids := array_append(
                v_ids,
                OLD.membership_permission_id
            );
        END IF;

        IF TG_OP <> 'DELETE' THEN
            v_ids := array_append(
                v_ids,
                NEW.membership_permission_id
            );
        END IF;

    END IF;

    FOREACH v_id IN ARRAY v_ids
    LOOP
        SELECT scope_mode
        INTO v_mode
        FROM membership_permissions
        WHERE id = v_id;

        IF NOT FOUND THEN
            CONTINUE;
        END IF;

        SELECT EXISTS (
            SELECT 1
            FROM membership_permission_scopes
            WHERE membership_permission_id = v_id
        )
        INTO v_has_scopes;

        IF v_mode = 'all_school' AND v_has_scopes THEN
            RAISE EXCEPTION
                'all_school permissions cannot have selected scopes.';
        END IF;

        IF v_mode = 'selected' AND NOT v_has_scopes THEN
            RAISE EXCEPTION
                'selected permissions must have at least one scope.';
        END IF;
    END LOOP;

    RETURN NULL;
END;
$$;

CREATE CONSTRAINT TRIGGER trg_validate_membership_permission_scope_mode
AFTER INSERT OR UPDATE OR DELETE
ON membership_permissions
DEFERRABLE INITIALLY DEFERRED
FOR EACH ROW
EXECUTE FUNCTION validate_membership_permission_scope_mode();

CREATE CONSTRAINT TRIGGER trg_validate_membership_permission_scope_links
AFTER INSERT OR UPDATE OR DELETE
ON membership_permission_scopes
DEFERRABLE INITIALLY DEFERRED
FOR EACH ROW
EXECUTE FUNCTION validate_membership_permission_scope_mode();


-- =========================================================
-- END OF MIGRATION 004
-- =========================================================
