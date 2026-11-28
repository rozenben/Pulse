// Local grace policy rules (core/policy.ts): values signed on this browser
// are the base; server-reported values can only tighten (INV-27, §5.6.3).
import { test } from "node:test";
import assert from "node:assert/strict";
import {
  type PolicyStore,
  localPolicy,
  policyRecords,
  storeSignedPolicy,
  stricter,
  syncPolicy,
  validPolicy,
} from "../src/core/policy.js";

class MemStore implements PolicyStore {
  m = new Map<string, unknown>();
  async get<T>(k: string) {
    return this.m.get(k) as T | undefined;
  }
  async list<T>(prefix: string) {
    return [...this.m.entries()].filter(([k]) => k.startsWith(prefix)).map(([, v]) => v as T);
  }
  async apply(puts: [string, unknown][], dels: string[]) {
    for (const k of dels) this.m.delete(k);
    for (const [k, v] of puts) this.m.set(k, v);
  }
}

const A = "cnv_a";
const B = "cnv_b";
const xy = async (db: PolicyStore, c: string) => {
  const p = await localPolicy(db, c);
  return [p.x, p.y];
};

test("built-in default is 60 s / 5 and valid ranges are enforced", async () => {
  const db = new MemStore();
  assert.deepEqual(await xy(db, A), [60, 5]);
  assert.ok(validPolicy(0, 0) && validPolicy(15, 1) && validPolicy(120, 10));
  for (const [x, y] of [[0, 5], [60, 0], [14, 5], [121, 5], [60, 11], [60.5, 5], [NaN, 5]] as const) {
    assert.equal(validPolicy(x, y), false, `${x}/${y}`);
  }
  await assert.rejects(storeSignedPolicy(db, "default", 300, 50, 2));
  assert.deepEqual(stricter({ x: 60, y: 5 }, { x: 30, y: 10 }), { x: 30, y: 5 });
  assert.deepEqual(stricter({ x: 60, y: 5 }, { x: 0, y: 0 }), { x: 0, y: 0 });
});

test("reviewer scenario: reading the head for a default-scope set never creates a per-chat override", async () => {
  const db = new MemStore();
  // Fresh browser; the server reports the implicit 60/5 at head version 1.
  assert.equal(await syncPolicy(db, A, { x: 60, y: 5, policy_version: 1, scope: "builtin" }), false);
  await storeSignedPolicy(db, "default", 0, 0, 2);
  assert.deepEqual(await xy(db, A), [0, 0]);
  assert.deepEqual(await xy(db, B), [0, 0]);
  // The server keeps claiming 60/5 (it never applied the Off), at any version.
  for (const v of [1, 2, 3, 1_000_000]) {
    assert.equal(await syncPolicy(db, A, { x: 60, y: 5, policy_version: v, scope: "chat" }), false);
    assert.equal(await syncPolicy(db, A, { x: 120, y: 10, policy_version: v }), false);
  }
  assert.deepEqual(await xy(db, A), [0, 0]);
  const recs = await policyRecords(db);
  assert.deepEqual(recs.signed.map((r) => r.scope), ["default"]);
  assert.deepEqual(recs.synced, []);
});

test("a legacy synced per-chat copy (earlier builds) cannot loosen a default signed here", async () => {
  const db = new MemStore();
  db.m.set("policy:" + A, { x: 60, y: 5, policy_version: 1, synced: true });
  await storeSignedPolicy(db, "default", 0, 0, 2);
  assert.deepEqual(await xy(db, A), [0, 0]);
  // …and still tightens a looser default.
  db.m.set("policy:" + B, { x: 30, y: 2, policy_version: 3, synced: true });
  await storeSignedPolicy(db, "default", 120, 10, 4);
  assert.deepEqual(await xy(db, B), [30, 2]);
  assert.deepEqual(await xy(db, A), [60, 5]);
});

test("a per-chat policy signed here overrides the default in both directions", async () => {
  const db = new MemStore();
  await storeSignedPolicy(db, "default", 0, 0, 2);
  await storeSignedPolicy(db, A, 120, 10, 3);
  assert.deepEqual(await xy(db, A), [120, 10]);
  assert.deepEqual(await xy(db, B), [0, 0]);
  await storeSignedPolicy(db, "default", 60, 5, 4);
  await storeSignedPolicy(db, A, 0, 0, 5);
  assert.deepEqual(await xy(db, A), [0, 0]);
  assert.deepEqual(await xy(db, B), [60, 5]);
});

test("server reports tighten only, per dimension, and stale reports are ignored", async () => {
  const db = new MemStore();
  await storeSignedPolicy(db, A, 60, 5, 4);
  assert.equal(await syncPolicy(db, A, { x: 30, y: 10, policy_version: 5, scope: "chat" }), true);
  assert.deepEqual(await xy(db, A), [30, 5], "x tightened, y not loosened");
  assert.equal(await syncPolicy(db, A, { x: 120, y: 10, policy_version: 6 }), false);
  assert.deepEqual(await xy(db, A), [30, 5]);
  assert.equal(await syncPolicy(db, A, { x: 0, y: 0, policy_version: 3 }), false, "older than the signature here");
  assert.equal(await syncPolicy(db, A, { x: 7, y: 99, policy_version: 9 }), false, "invalid values");
  assert.equal(await syncPolicy(db, A, null), false);
  assert.equal(await syncPolicy(db, A, { x: 0, y: 0, policy_version: 6 }), true);
  assert.deepEqual(await xy(db, A), [0, 0]);
  assert.deepEqual(await xy(db, B), [60, 5], "an overlay is per chat");
});

test("a signature here supersedes only the overlays in its scope", async () => {
  const db = new MemStore();
  // Another device set default Off (seen in chat A) and chat B Off.
  await syncPolicy(db, A, { x: 0, y: 0, policy_version: 3, scope: "default" });
  await syncPolicy(db, B, { x: 0, y: 0, policy_version: 3, scope: "chat" });
  assert.deepEqual([await xy(db, A), await xy(db, B)], [[0, 0], [0, 0]]);
  // Signing a new default here replaces the old default everywhere, but not
  // the per-chat Off that still applies to B on the server.
  await storeSignedPolicy(db, "default", 60, 5, 4);
  assert.deepEqual(await xy(db, A), [60, 5]);
  assert.deepEqual(await xy(db, B), [0, 0]);
  // Only a per-chat signature for B on this browser loosens B.
  await storeSignedPolicy(db, B, 60, 5, 5);
  assert.deepEqual(await xy(db, B), [60, 5]);
  assert.deepEqual((await policyRecords(db)).synced, []);
});
