import { AppError } from "../../errors/app-error.js";
import { createMockIdentityProvider } from "./providers/mock.provider.js";

const registeredProviders = new Map();

export function registerIdentityVerificationProvider(provider) {
  if (!provider || typeof provider.code !== "string" ||
      !/^[a-z][a-z0-9_]{1,59}$/.test(provider.code) ||
      typeof provider.initiate !== "function" ||
      typeof provider.verifyCallback !== "function") {
    throw new TypeError("Identity verification provider must implement code, initiate(), and verifyCallback().");
  }
  if (provider.code === "mock") {
    throw new TypeError("The mock provider is reserved and cannot be replaced.");
  }
  if (registeredProviders.has(provider.code)) {
    throw new Error(`Identity verification provider is already registered: ${provider.code}`);
  }
  registeredProviders.set(provider.code, Object.freeze(provider));
}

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

  const provider = registeredProviders.get(providerCode);
  if (provider) return provider;

  throw new AppError("No supported identity verification provider is configured.", {
    code: "IDENTITY_PROVIDER_UNAVAILABLE",
    statusCode: 503,
    publicMessage: "سرویس مستقل تطبیق کد ملی و شماره همراه در حال حاضر در دسترس نیست."
  });
}

export function assertIdentityVerificationProviderConfiguration() {
  const providerCode = process.env.IDENTITY_VERIFICATION_PROVIDER;
  if (!providerCode) {
    throw new Error("IDENTITY_VERIFICATION_PROVIDER must be configured before enabling registration verification.");
  }

  if (providerCode === "mock") {
    if (process.env.NODE_ENV === "production") {
      throw new Error("IDENTITY_VERIFICATION_PROVIDER=mock is forbidden in production.");
    }
    if (typeof process.env.IDENTITY_VERIFICATION_MOCK_SECRET !== "string" ||
        Buffer.byteLength(process.env.IDENTITY_VERIFICATION_MOCK_SECRET, "utf8") < 32) {
      throw new Error("IDENTITY_VERIFICATION_MOCK_SECRET must contain at least 32 bytes.");
    }
    return;
  }

  if (!registeredProviders.has(providerCode)) {
    throw new Error(`Identity verification provider adapter is not registered: ${providerCode}`);
  }
}
