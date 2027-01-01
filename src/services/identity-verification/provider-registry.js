import { AppError } from "../../errors/app-error.js";
import { createMockIdentityProvider } from "./providers/mock.provider.js";

export function getIdentityVerificationProvider() {
  const providerCode = process.env.IDENTITY_VERIFICATION_PROVIDER;

  if (providerCode === "mock") {
    if (process.env.NODE_ENV === "production") {
      throw new AppError("The mock identity provider is forbidden in production.", {
        code: "IDENTITY_PROVIDER_CONFIGURATION_ERROR",
        statusCode: 500,
        publicMessage: "ارائه‌دهنده احراز مالکیت هویت به‌درستی پیکربندی نشده است."
      });
    }
    return createMockIdentityProvider();
  }

  throw new AppError("No supported identity verification provider is configured.", {
    code: "IDENTITY_PROVIDER_UNAVAILABLE",
    statusCode: 503,
    publicMessage: "سرویس مستقل تطبیق کد ملی و شماره همراه در حال حاضر در دسترس نیست."
  });
}

export function assertIdentityVerificationProviderConfiguration() {
  const providerCode = process.env.IDENTITY_VERIFICATION_PROVIDER;
  if (providerCode === "mock" && process.env.NODE_ENV === "production") {
    throw new Error("IDENTITY_VERIFICATION_PROVIDER=mock is forbidden in production.");
  }
  if (!providerCode) {
    throw new Error("IDENTITY_VERIFICATION_PROVIDER must be configured before enabling registration verification.");
  }
  if (providerCode !== "mock") {
    throw new Error(`Unsupported identity verification provider: ${providerCode}`);
  }
  if (typeof process.env.IDENTITY_VERIFICATION_MOCK_SECRET !== "string" ||
      Buffer.byteLength(process.env.IDENTITY_VERIFICATION_MOCK_SECRET, "utf8") < 32) {
    throw new Error("IDENTITY_VERIFICATION_MOCK_SECRET must contain at least 32 bytes.");
  }
}
