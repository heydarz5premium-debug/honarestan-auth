-- Migration 013: enforce that every stored digest references a registered HMAC key version.
-- Existing digest versions are registered as read_only; no key material is stored here.
-- The registration timestamp is migration time because historical key activation time
-- cannot be reliably inferred from digest rows.

INSERT INTO public.user_identifier_hmac_keys (
    identifier_type,
    key_version,
    key_state,
    activated_at,
    retired_at,
    created_at,
    updated_at
)
SELECT
    d.identifier_type,
    d.hmac_key_version,
    'read_only',
    NOW(),
    NULL,
    NOW(),
    NOW()
FROM public.user_identifier_digests AS d
LEFT JOIN public.user_identifier_hmac_keys AS k
       ON k.identifier_type = d.identifier_type
      AND k.key_version = d.hmac_key_version
WHERE k.identifier_type IS NULL
GROUP BY d.identifier_type, d.hmac_key_version
ON CONFLICT (identifier_type, key_version) DO NOTHING;

ALTER TABLE public.user_identifier_digests
    ADD CONSTRAINT fk_identifier_digests_hmac_key_registry
    FOREIGN KEY (identifier_type, hmac_key_version)
    REFERENCES public.user_identifier_hmac_keys (identifier_type, key_version)
    ON UPDATE RESTRICT
    ON DELETE RESTRICT;
