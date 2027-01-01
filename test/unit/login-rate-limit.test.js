import test from "node:test";
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import {
  assertLoginRateLimitConfiguration,
  resetLoginRateLimitKeyCacheForTests
} from "../../src/services/login-rate-limit.service.js";

test("requires a valid independent IP rate-limit HMAC keyring", () => {
  const previousKeys = process.env.LOGIN_RATE_LIMIT_IP_HMAC_KEYS_JSON;
  const previousActive = process.env.LOGIN_RATE_LIMIT_IP_HMAC_ACTIVE_KEY_VERSION;
  try {
    delete process.env.LOGIN_RATE_LIMIT_IP_HMAC_KEYS_JSON;
    resetLoginRateLimitKeyCacheForTests();
    assert.throws(assertLoginRateLimitConfiguration, { code: "RATE_LIMIT_KEY_CONFIGURATION_ERROR" });

    process.env.LOGIN_RATE_LIMIT_IP_HMAC_KEYS_JSON = JSON.stringify({
      "1": randomBytes(32).toString("base64"),
      "2": randomBytes(32).toString("base64")
    });
    process.env.LOGIN_RATE_LIMIT_IP_HMAC_ACTIVE_KEY_VERSION = "2";
    resetLoginRateLimitKeyCacheForTests();
    assert.doesNotThrow(assertLoginRateLimitConfiguration);

    process.env.LOGIN_RATE_LIMIT_IP_HMAC_ACTIVE_KEY_VERSION = "3";
    assert.throws(assertLoginRateLimitConfiguration, { code: "RATE_LIMIT_KEY_CONFIGURATION_ERROR" });
  } finally {
    if (previousKeys === undefined) delete process.env.LOGIN_RATE_LIMIT_IP_HMAC_KEYS_JSON;
    else process.env.LOGIN_RATE_LIMIT_IP_HMAC_KEYS_JSON = previousKeys;
    if (previousActive === undefined) delete process.env.LOGIN_RATE_LIMIT_IP_HMAC_ACTIVE_KEY_VERSION;
    else process.env.LOGIN_RATE_LIMIT_IP_HMAC_ACTIVE_KEY_VERSION = previousActive;
    resetLoginRateLimitKeyCacheForTests();
  }
});
