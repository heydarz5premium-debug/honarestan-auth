import test from "node:test";
import assert from "node:assert/strict";
import { validatePassword } from "../../src/services/auth.service.js";

test("accepts a long password using at least three character classes", () => {
  assert.doesNotThrow(() => validatePassword("Correct-Horse-42!", "0084575948"));
});

test("rejects short, weak and identifier-containing passwords", () => {
  for (const password of ["short", "alllowercasepassword", "Correct-0084575948!"]) {
    assert.throws(() => validatePassword(password, "0084575948"), { code: "WEAK_PASSWORD" });
  }
});
