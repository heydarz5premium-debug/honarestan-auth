-- =========================================================
-- 008_create_iran_geography_tables
-- Iran Geography Reference Tables
-- PostgreSQL 18+
-- =========================================================


-- =========================================================
-- 1. PROVINCES
-- =========================================================

CREATE TABLE provinces (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    code VARCHAR(10) NOT NULL,
    name VARCHAR(100) NOT NULL,

    status VARCHAR(20) NOT NULL DEFAULT 'active',

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT chk_provinces_code
        CHECK (
            code = BTRIM(code)
            AND code <> ''
        ),

    CONSTRAINT chk_provinces_name
        CHECK (
            name = BTRIM(name)
            AND name <> ''
        ),

    CONSTRAINT chk_provinces_status
        CHECK (status IN ('active', 'inactive'))
);

-- Province code must be unique regardless of letter case.
CREATE UNIQUE INDEX uq_provinces_code_ci
    ON provinces (LOWER(code));

CREATE INDEX idx_provinces_name_ci
    ON provinces (LOWER(name));

CREATE INDEX idx_provinces_status
    ON provinces (status);


-- =========================================================
-- 2. COUNTIES
-- =========================================================

CREATE TABLE counties (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    province_id UUID NOT NULL,

    code VARCHAR(20) NOT NULL,
    name VARCHAR(150) NOT NULL,

    status VARCHAR(20) NOT NULL DEFAULT 'active',

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT fk_counties_province
        FOREIGN KEY (province_id)
        REFERENCES provinces(id)
        ON UPDATE RESTRICT
        ON DELETE RESTRICT,

    -- Required for future composite foreign keys.
    CONSTRAINT uq_counties_id_province
        UNIQUE (id, province_id),

    CONSTRAINT chk_counties_code
        CHECK (
            code = BTRIM(code)
            AND code <> ''
        ),

    CONSTRAINT chk_counties_name
        CHECK (
            name = BTRIM(name)
            AND name <> ''
        ),

    CONSTRAINT chk_counties_status
        CHECK (status IN ('active', 'inactive'))
);

-- County code is unique within its province.
CREATE UNIQUE INDEX uq_counties_province_code_ci
    ON counties (province_id, LOWER(code));

CREATE INDEX idx_counties_province_status
    ON counties (province_id, status);

CREATE INDEX idx_counties_province_name_ci
    ON counties (province_id, LOWER(name));


-- =========================================================
-- 3. EDUCATION DISTRICTS
-- =========================================================

CREATE TABLE education_districts (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    province_id UUID NOT NULL,

    code VARCHAR(20) NOT NULL,
    name VARCHAR(150) NOT NULL,

    status VARCHAR(20) NOT NULL DEFAULT 'active',

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT fk_education_districts_province
        FOREIGN KEY (province_id)
        REFERENCES provinces(id)
        ON UPDATE RESTRICT
        ON DELETE RESTRICT,

    -- Required for future composite foreign keys.
    CONSTRAINT uq_education_districts_id_province
        UNIQUE (id, province_id),

    CONSTRAINT chk_education_districts_code
        CHECK (
            code = BTRIM(code)
            AND code <> ''
        ),

    CONSTRAINT chk_education_districts_name
        CHECK (
            name = BTRIM(name)
            AND name <> ''
        ),

    CONSTRAINT chk_education_districts_status
        CHECK (status IN ('active', 'inactive'))
);

-- Education district code is unique within its province.
CREATE UNIQUE INDEX uq_education_districts_province_code_ci
    ON education_districts (province_id, LOWER(code));

CREATE INDEX idx_education_districts_province_status
    ON education_districts (province_id, status);

CREATE INDEX idx_education_districts_province_name_ci
    ON education_districts (province_id, LOWER(name));


-- =========================================================
-- 4. SETTLEMENTS
-- Cities and villages
-- =========================================================

CREATE TABLE settlements (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    county_id UUID NOT NULL,

    -- Official settlement code, if available.
    code VARCHAR(30),

    name VARCHAR(150) NOT NULL,

    settlement_type VARCHAR(10) NOT NULL,

    status VARCHAR(20) NOT NULL DEFAULT 'active',

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT fk_settlements_county
        FOREIGN KEY (county_id)
        REFERENCES counties(id)
        ON UPDATE RESTRICT
        ON DELETE RESTRICT,

    -- Required for future composite foreign keys.
    CONSTRAINT uq_settlements_id_county
        UNIQUE (id, county_id),

    CONSTRAINT chk_settlements_code
        CHECK (
            code IS NULL
            OR (
                code = BTRIM(code)
                AND code <> ''
            )
        ),

    CONSTRAINT chk_settlements_name
        CHECK (
            name = BTRIM(name)
            AND name <> ''
        ),

    CONSTRAINT chk_settlements_type
        CHECK (
            settlement_type IN ('city', 'village')
        ),

    CONSTRAINT chk_settlements_status
        CHECK (
            status IN ('active', 'inactive')
        )
);

-- A non-null settlement code must be unique within its county.
CREATE UNIQUE INDEX uq_settlements_county_code_ci
    ON settlements (county_id, LOWER(code))
    WHERE code IS NOT NULL;

CREATE INDEX idx_settlements_county_status
    ON settlements (county_id, status);

CREATE INDEX idx_settlements_county_name_ci
    ON settlements (county_id, LOWER(name));

CREATE INDEX idx_settlements_type_status
    ON settlements (settlement_type, status);


-- =========================================================
-- END OF MIGRATION 008
-- =========================================================