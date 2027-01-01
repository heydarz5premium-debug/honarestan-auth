
CREATE TABLE schools (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    school_code VARCHAR(30) NOT NULL,
    name VARCHAR(200) NOT NULL,
    short_name VARCHAR(100),

    school_type VARCHAR(50),

    province VARCHAR(100),
    county VARCHAR(100),
    district VARCHAR(100),

    address TEXT,
    phone VARCHAR(30),
    email VARCHAR(254),

    status VARCHAR(20) NOT NULL DEFAULT 'pending',

    created_by UUID NOT NULL,
    approved_by UUID,
    approved_at TIMESTAMPTZ,

    suspended_at TIMESTAMPTZ,
    suspension_reason TEXT,

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    deleted_at TIMESTAMPTZ,

    CONSTRAINT fk_schools_created_by
        FOREIGN KEY (created_by)
        REFERENCES users(id)
        ON DELETE RESTRICT,

    CONSTRAINT fk_schools_approved_by
        FOREIGN KEY (approved_by)
        REFERENCES users(id)
        ON DELETE RESTRICT,

    CONSTRAINT chk_schools_code
        CHECK (
            LENGTH(BTRIM(school_code)) > 0
            AND school_code = BTRIM(school_code)
        ),

    CONSTRAINT chk_schools_name
        CHECK (LENGTH(BTRIM(name)) > 0),

    CONSTRAINT chk_schools_status
        CHECK (
            status IN (
                'pending',
                'active',
                'suspended',
                'inactive'
            )
        ),

    CONSTRAINT chk_schools_approval
        CHECK (
            (approved_by IS NULL AND approved_at IS NULL)
            OR
            (approved_by IS NOT NULL AND approved_at IS NOT NULL)
        ),

    CONSTRAINT chk_schools_suspension
        CHECK (
            (
                status = 'suspended'
                AND suspended_at IS NOT NULL
                AND NULLIF(BTRIM(suspension_reason), '') IS NOT NULL
            )
            OR
            (
                status <> 'suspended'
                AND suspended_at IS NULL
                AND suspension_reason IS NULL
            )
        ),

    CONSTRAINT chk_schools_deleted_status
        CHECK (
            deleted_at IS NULL
            OR status = 'inactive'
        )
);

CREATE UNIQUE INDEX uq_schools_school_code_global
    ON schools (LOWER(school_code));

CREATE INDEX idx_schools_status
    ON schools(status);

CREATE INDEX idx_schools_province_county
    ON schools(province, county);

CREATE INDEX idx_schools_created_by
    ON schools(created_by);

CREATE INDEX idx_schools_approved_by
    ON schools(approved_by);

CREATE INDEX idx_schools_created_at
    ON schools(created_at);
