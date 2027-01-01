import test from "node:test";
import assert from "node:assert/strict";
import argon2 from "argon2";

test("password hashes use Argon2id and verify only the original password", async () => {
  const password = "Correct-Horse-42!WithMore";
  const hash = await argon2.hash(password, {
    type: argon2.argon2id,
    memoryCost: 19456,
    timeCost: 2,
    parallelism: 1,
    hashLength: 32
  });
  assert.equal(await argon2.verify(hash, password), true);
  assert.equal(await argon2.verify(hash, "Incorrect-Horse-42!"), false);
  assert.match(hash, /^\$argon2id\$/);
});
