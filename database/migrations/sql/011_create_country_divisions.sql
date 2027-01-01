-- Migration 011: Generic, version-aware administrative geography hierarchy.
-- No reference data is seeded by this migration.

CREATE TABLE public.country_divisions (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    country_code VARCHAR(2) NOT NULL DEFAULT 'IR',
    division_type VARCHAR(20) NOT NULL,
    parent_id UUID,

    name VARCHAR(200) NOT NULL,

    status VARCHAR(20) NOT NULL DEFAULT 'active',
    valid_from DATE,
    valid_to DATE,
    metadata JSONB NOT NULL DEFAULT '{}'::JSONB,

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT fk_country_divisions_parent
        FOREIGN KEY (parent_id)
        REFERENCES public.country_divisions(id)
        ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT chk_country_divisions_country_code
        CHECK (country_code ~ '^[A-Z]{2}$'),
    CONSTRAINT chk_country_divisions_type
        CHECK (division_type IN (
            'country', 'province', 'county', 'bakhsh',
            'city', 'dehestan', 'village'
        )),
    CONSTRAINT chk_country_divisions_name
        CHECK (NULLIF(BTRIM(name), '') IS NOT NULL),
    CONSTRAINT chk_country_divisions_status
        CHECK (status IN ('active', 'inactive')),
    CONSTRAINT chk_country_divisions_validity
        CHECK (valid_to IS NULL OR valid_from IS NULL OR valid_to >= valid_from),
    CONSTRAINT chk_country_divisions_metadata
        CHECK (JSONB_TYPEOF(metadata) = 'object'),
    CONSTRAINT uq_country_divisions_id_country_type
        UNIQUE (id, country_code, division_type)
);

CREATE UNIQUE INDEX uq_country_divisions_country_root
    ON public.country_divisions(country_code)
    WHERE division_type = 'country';

-- Source identifiers are versioned separately from stable local division IDs.
CREATE TABLE public.country_division_sources (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    division_id UUID NOT NULL,
    country_code VARCHAR(2) NOT NULL,
    division_type VARCHAR(20) NOT NULL,
    source_name VARCHAR(150) NOT NULL,
    source_version VARCHAR(80) NOT NULL,
    source_year SMALLINT,
    official_code VARCHAR(50),
    source_name_value VARCHAR(200),
    source_metadata JSONB NOT NULL DEFAULT '{}'::JSONB,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT fk_country_division_sources_division
        FOREIGN KEY (division_id, country_code, division_type)
        REFERENCES public.country_divisions(id, country_code, division_type)
        ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT chk_country_division_sources_source
        CHECK (
            NULLIF(BTRIM(source_name), '') IS NOT NULL
            AND NULLIF(BTRIM(source_version), '') IS NOT NULL
        ),
    CONSTRAINT chk_country_division_sources_official_code
        CHECK (official_code IS NULL OR NULLIF(BTRIM(official_code), '') IS NOT NULL),
    CONSTRAINT chk_country_division_sources_metadata
        CHECK (JSONB_TYPEOF(source_metadata) = 'object'),
    CONSTRAINT uq_country_division_source_version_per_division
        UNIQUE (division_id, source_name, source_version)
);

CREATE UNIQUE INDEX uq_country_division_source_official_code
    ON public.country_division_sources(
        source_name, source_version, country_code, division_type, official_code
    )
    WHERE official_code IS NOT NULL;

CREATE INDEX idx_country_division_sources_division
    ON public.country_division_sources(division_id);

CREATE INDEX idx_country_divisions_parent
    ON public.country_divisions(parent_id);
CREATE INDEX idx_country_divisions_type_status
    ON public.country_divisions(division_type, status);
CREATE INDEX idx_country_divisions_name_ci
    ON public.country_divisions(LOWER(name));

CREATE OR REPLACE FUNCTION public.validate_country_division_hierarchy()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
DECLARE
    parent_type VARCHAR(20);
    parent_country_code VARCHAR(2);
    creates_cycle BOOLEAN;
BEGIN
    -- Serialize hierarchy mutations so concurrent parent changes cannot
    -- create a cycle that each transaction would miss independently.
    PERFORM pg_advisory_xact_lock(
        hashtextextended('honarestan:country-division-hierarchy', 0)
    );

    IF TG_OP = 'UPDATE' THEN
        IF NEW.id IS DISTINCT FROM OLD.id
           OR NEW.division_type IS DISTINCT FROM OLD.division_type
           OR NEW.country_code IS DISTINCT FROM OLD.country_code THEN
            RAISE EXCEPTION 'country division id, country_code and division_type are immutable';
        END IF;
    END IF;

    IF NEW.division_type = 'country' THEN
        IF NEW.parent_id IS NOT NULL THEN
            RAISE EXCEPTION 'country division cannot have a parent';
        END IF;
    ELSE
        IF NEW.parent_id IS NULL THEN
            RAISE EXCEPTION 'non-country division must have a parent';
        END IF;

        SELECT division_type, country_code
          INTO parent_type, parent_country_code
          FROM public.country_divisions
         WHERE id = NEW.parent_id;

        IF parent_type IS NULL THEN
            RAISE EXCEPTION 'parent country division % does not exist', NEW.parent_id;
        END IF;

        IF parent_country_code IS DISTINCT FROM NEW.country_code THEN
            RAISE EXCEPTION 'parent and child country_code values must match';
        END IF;

        IF NOT (
            (NEW.division_type = 'province' AND parent_type = 'country') OR
            (NEW.division_type = 'county' AND parent_type = 'province') OR
            (NEW.division_type = 'bakhsh' AND parent_type = 'county') OR
            (NEW.division_type IN ('city', 'dehestan') AND parent_type = 'bakhsh') OR
            (NEW.division_type = 'village' AND parent_type = 'dehestan')
        ) THEN
            RAISE EXCEPTION 'invalid parent type % for division type %',
                parent_type, NEW.division_type;
        END IF;
    END IF;

    IF NEW.parent_id IS NOT NULL THEN
        WITH RECURSIVE ancestors(id, parent_id) AS (
            SELECT d.id, d.parent_id
              FROM public.country_divisions d
             WHERE d.id = NEW.parent_id
            UNION ALL
            SELECT p.id, p.parent_id
              FROM public.country_divisions p
              JOIN ancestors a ON p.id = a.parent_id
        )
        SELECT EXISTS (SELECT 1 FROM ancestors WHERE id = NEW.id)
          INTO creates_cycle;

        IF creates_cycle THEN
            RAISE EXCEPTION 'country division hierarchy cycle detected';
        END IF;
    END IF;

    RETURN NEW;
END;
$$;

CREATE TRIGGER trg_validate_country_division_hierarchy
BEFORE INSERT OR UPDATE OF id, parent_id, division_type, country_code
ON public.country_divisions
FOR EACH ROW
EXECUTE FUNCTION public.validate_country_division_hierarchy();

ALTER TABLE public.schools
    ADD COLUMN location_division_id UUID,
    ADD CONSTRAINT fk_schools_location_division
        FOREIGN KEY (location_division_id)
        REFERENCES public.country_divisions(id)
        ON UPDATE RESTRICT ON DELETE RESTRICT;

CREATE INDEX idx_schools_location_division
    ON public.schools(location_division_id)
    WHERE location_division_id IS NOT NULL;
