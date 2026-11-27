import { test } from "node:test";
import assert from "node:assert/strict";
import { buildRequestOptions } from "../src/webauthn.js";

test("user verification is always required", () => {
  const o = buildRequestOptions({
    digest: new Uint8Array(32),
    rpId: "localhost",
    allowCredentialIds: [new Uint8Array([1, 2, 3])],
  });
  assert.equal(o.userVerification, "required");
  assert.equal(o.challenge.length, 32);
});

test("rejects a digest that is not 32 bytes", () => {
  assert.throws(() =>
    buildRequestOptions({ digest: new Uint8Array(31), rpId: "x", allowCredentialIds: [new Uint8Array(1)] }),
  );
});

test("rejects an empty allow-list", () => {
  assert.throws(() => buildRequestOptions({ digest: new Uint8Array(32), rpId: "x", allowCredentialIds: [] }));
});
