# Identity verification provider adapter

The registration flow requires an independent provider that can establish the relationship between the applicant's national ID and mobile number. A mobile OTP by itself is not sufficient evidence of national-ID ownership.

## Adapter contract

A provider module must register one adapter before application startup validation:

```js
import { registerIdentityVerificationProvider } from "../services/identity-verification/provider-registry.js";

registerIdentityVerificationProvider({
  code: "provider_code",

  async initiate({ requestId, nationalId, mobile, idempotencyKey, expiresAt }) {
    // Call the provider using TLS and its server-side credentials.
    // Return only a provider reference, expiry and sanitized metadata.
    return {
      providerReference: "provider-issued-reference",
      expiresAt: new Date(Date.now() + 10 * 60 * 1000),
      metadata: {}
    };
  },

  async verifyCallback({ rawBody, signature }) {
    // Verify the provider's signature over the exact raw bytes.
    // Validate timestamp/replay rules required by the provider.
    // Return only the normalized fields consumed by the service.
    return {
      providerEventId: "provider-event-id",
      providerReference: "provider-issued-reference",
      eventType: "identity_verification_completed",
      outcome: "verified", // or "failed"
      metadata: {}
    };
  }
});
```

Set `IDENTITY_VERIFICATION_PROVIDER` to the adapter's `code` and
`IDENTITY_VERIFICATION_PROVIDER_MODULE` to its module specifier.

## Security requirements

- The provider must perform authoritative national-ID/mobile matching.
- Do not treat delivery or confirmation of an OTP as national-ID ownership proof.
- Never store provider credentials or key material in PostgreSQL.
- Never put raw national IDs, mobile numbers, OTPs, callback bodies, or credentials in metadata or logs.
- Callback signature verification must use the exact raw HTTP request bytes.
- Enforce provider timestamp/replay rules, event idempotency and TLS.
- Return a stable provider reference and event ID.
- Keep provider-specific behavior inside the adapter. The application service must not depend on a vendor SDK or vendor-specific response schema.
- The built-in `mock` adapter is for local development and automated tests only. Startup rejects it in production.

## Callback

The application endpoint is:

`POST /api/v1/auth/identity-verification/callback`

The adapter-specific signature is passed in the `x-provider-signature` header. The adapter is responsible for interpreting and validating that signature.

The service stores a keyed fingerprint and normalized event metadata, not the raw callback payload.

## Applicant status and retry

The registration response includes a high-entropy `verificationKey`. The client
must protect it like a request-scoped secret; it is not an access token,
refresh token, or login session.

- Retry provider initiation:
  `POST /api/v1/auth/registration-requests/:requestId/identity-verification/start`
- Poll request state:
  `POST /api/v1/auth/registration-requests/:requestId/status`

Both endpoints require the `verificationKey` in the JSON body and return no
national ID, mobile number, password, provider reference, or session token.
The database stores only a SHA-256 digest of the capability.
