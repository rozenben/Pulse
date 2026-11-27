// Node smoke test: the WASM build reproduces the Rust test vectors.
import { createRequire } from 'node:module';
import { readFileSync } from 'node:fs';
import assert from 'node:assert/strict';

const require = createRequire(import.meta.url);
const here = new URL('.', import.meta.url).pathname;
const core = require(`${here}../pkg-node/pulse_wasm.js`);
const vec = (n) => JSON.parse(readFileSync(`${here}../../pulse-core/testvectors/${n}`, 'utf8'));

// 1. Assertion digests (PULSE-AA-v1 / PULSE-GA-v1) match Rust.
const assertions = vec('assertions.json');
const list = Array.isArray(assertions) ? assertions : Object.values(assertions).flat();
let n = 0;
for (const v of list) {
  if (!v || !v.payload || !v.digest) continue;
  const fn = v.domain === 'PULSE-GA-v1' ? core.graceDigest : core.assertionDigest;
  assert.equal(fn(JSON.stringify(v.payload)), v.digest, v.name);
  n++;
}
assert.ok(n > 0, 'no assertion vectors found');

// 2. Deterministic seal reproduces C and content_hash; open round-trips.
const s = vec('sealed.json');
const secrets = JSON.stringify({ k_c: s.k_c, r: s.r, iv: s.iv });
const body = new TextEncoder().encode(s.body);
const out = JSON.parse(core.seal('text', body, s.conversation_id, s.sender_credential_id, secrets));
assert.equal(out.c, s.c);
assert.equal(out.content_hash, s.content_hash);
assert.equal(core.assertionDigest(JSON.stringify(s.assertion.signed_payload)), s.assertion_digest);
const opened = JSON.parse(core.open(s.c, s.k_c, s.conversation_id, s.sender_credential_id));
assert.equal(Buffer.from(opened.body_b64, 'base64url').toString(), s.body);

// 3. Tampering is rejected.
const c = Buffer.from(s.c, 'base64url');
c[40] ^= 1;
assert.throws(() => core.open(c.toString('base64url'), s.k_c, s.conversation_id, s.sender_credential_id), /SEALED_CONTENT_INVALID/);
const other = s.conversation_id.slice(0, -1) + (s.conversation_id.endsWith('0') ? '1' : '0');
assert.throws(() => core.open(s.c, s.k_c, other, s.sender_credential_id));

// 4. Random seal round-trips.
const r = JSON.parse(core.seal('text', body, s.conversation_id, s.sender_credential_id));
assert.notEqual(r.c, s.c);
assert.equal(core.contentHash(Buffer.from(r.c, 'base64url')), r.content_hash);

console.log(`wasm smoke: ok (${n} digest vectors, sealed vector, tamper checks)`);
