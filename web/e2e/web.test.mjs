// M23 end-to-end suite: WebAuthn enrollment and gated message writes from
// the web client, against the stack started by `make run`.
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { ROOT, WEB, startStack, stopStack, newPrimary, newBrowser, enroll, pageApi, devEnv } from "./harness.mjs";
import { execFileSync } from "node:child_process";

let primary, b, page;

before(async () => {
  await startStack();
  primary = await newPrimary();
  b = await newBrowser({ isUserVerified: true });
  page = b.page;
  await enroll(page, primary);
  await page.getByTestId("nav-chat").waitFor({ timeout: 30_000 });
});

after(async () => {
  await b?.browser.close();
  await stopStack(); // idempotent safety net if a test failed before the last one
});

test("the digest computed in the browser equals the Rust test vectors", async () => {
  const vectors = JSON.parse(readFileSync(join(ROOT, "crates/pulse-core/testvectors/assertions.json"), "utf8")).vectors;
  assert.ok(vectors.length > 0);
  const got = await page.evaluate(async (vs) => {
    const core = await window.pulseCore();
    return vs.map((v) =>
      v.domain === "PULSE-GA-v1" ? core.graceDigest(JSON.stringify(v.payload)) : core.assertionDigest(JSON.stringify(v.payload)),
    );
  }, vectors.filter((v) => v.domain === "PULSE-AA-v1" || v.domain === "PULSE-GA-v1"));
  const want = vectors.filter((v) => v.domain === "PULSE-AA-v1" || v.domain === "PULSE-GA-v1").map((v) => v.digest);
  assert.deepEqual(got, want);
});

test("dev outbox: the newest code is shown first and on the code step, even with many older entries", async () => {
  // More than one page of older entries (the outbox used to list the oldest 50).
  execFileSync("psql", [devEnv().PULSE_DATABASE_URL, "-qc",
    "INSERT INTO dev_outbox (channel, recipient, kind, body) SELECT 'PUSH', 'filler', 'push', '{}'::jsonb FROM generate_series(1, 60)"],
    { env: devEnv() });
  const p2 = await newPrimary();
  const b2 = await newBrowser({ isUserVerified: true });
  try {
    const pg = b2.page;
    await pg.goto(WEB + "/");
    // Typed with spaces: the helper normalises like the server does.
    const spaced = p2.phone.replace(/^(\+\d)(\d{3})(\d{3})(\d+)$/, "$1 $2 $3 $4");
    await pg.getByTestId("handle").fill(spaced);
    await pg.getByTestId("start").click();
    await pg.getByTestId("dev-code").waitFor({ timeout: 20_000 });
    const shown = (await pg.locator('[data-testid="dev-code"] .otp-code').textContent()).trim();
    assert.match(shown, /^\d{6}$/);
    await pg.getByTestId("dev-code-use").click();
    assert.equal(await pg.getByTestId("otp").inputValue(), shown);
    await pg.goto(WEB + "/#/outbox");
    const first = pg.getByTestId("outbox-row").first();
    await first.waitFor({ timeout: 10_000 });
    assert.match(await first.textContent(), new RegExp(p2.phone.replace("+", "\\+")));
    assert.match(await first.textContent(), new RegExp(shown));
  } finally {
    await b2.browser.close();
  }
});

test("a replayed message send returns the original result; tampered content or a forged proof is refused", async () => {
  const peer = await newPrimary();
  const conv = await pageApi(page, "POST", "/v1/conversations", { kind: "DIRECT", peer_user_id: peer.user_id });
  assert.ok(conv.ok, JSON.stringify(conv));
  const cid = conv.body.conversation_id;
  await peer.cli("accept", "--conversation", cid);
  const body = await page.evaluate(async (cid) => {
    const d = window.pulseDev;
    const core = await window.pulseCore();
    const st = d.loadState();
    const sealed = JSON.parse(core.seal("text", new TextEncoder().encode("replay target"), cid, st.credentialId));
    const env = await d.signAssertion("MESSAGE_SEND", { type: "conversation", id: cid }, sealed.content_hash);
    const other = JSON.parse(core.seal("text", new TextEncoder().encode("other"), cid, st.credentialId));
    return { conversation_id: cid, ciphertext: sealed.c, recipient_envelopes: [], action_assertion: env, other: other.c };
  }, cid);
  const otherC = body.other;
  delete body.other;
  const r1 = await pageApi(page, "POST", "/v1/messages", body);
  assert.ok(r1.ok, JSON.stringify(r1));
  assert.ok(r1.body.assertion_id);

  // Identical retry: the original result, never a second message (INV-10).
  const r2 = await pageApi(page, "POST", "/v1/messages", body);
  assert.ok(r2.ok, `identical retry must return the original result, got ${r2.code}`);
  assert.equal(r2.body.assertion_id, r1.body.assertion_id);

  // The spent challenge cannot carry different content.
  const r3 = await pageApi(page, "POST", "/v1/messages", { ...body, ciphertext: otherC });
  assert.equal(r3.ok, false);
  assert.equal(r3.code, "ASSERTION_PAYLOAD_MISMATCH");

  // A forged proof is refused, not answered from the store.
  const forged = structuredClone(body);
  const sig = forged.action_assertion.signature;
  forged.action_assertion.signature = sig.slice(0, 20) + (sig[20] === "A" ? "B" : "A") + sig.slice(21);
  const r4 = await pageApi(page, "POST", "/v1/messages", forged);
  assert.equal(r4.ok, false);
  assert.equal(r4.code, "ASSERTION_SIGNATURE_INVALID");
});

test("a WebAuthn credential cannot anchor grace (ack grace:null)", async () => {
  const peer = await newPrimary();
  const conv = await pageApi(page, "POST", "/v1/conversations", { kind: "DIRECT", peer_user_id: peer.user_id });
  assert.ok(conv.ok, JSON.stringify(conv));
  const cid = conv.body.conversation_id;
  await peer.cli("accept", "--conversation", cid);
  const ack = await page.evaluate(async (cid) => {
    const d = window.pulseDev;
    const core = await window.pulseCore();
    const st = d.loadState();
    const sealed = JSON.parse(core.seal("text", new TextEncoder().encode("hi"), cid, st.credentialId));
    const gk = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, false, ["sign"]);
    const spki = new Uint8Array(await crypto.subtle.exportKey("spki", gk.publicKey));
    const b64 = (u) => btoa(String.fromCharCode(...u)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
    const env = await d.signAssertion("MESSAGE_SEND", { type: "conversation", id: cid }, sealed.content_hash, {
      grace: { gk_pub: b64(spki), x_s: 60, y_max: 5, policy_version: 1 },
    });
    const path = "/v1/ws";
    const proof = await d.dpopProof("GET", location.origin + path, st.accessToken);
    const url = `${location.origin.replace("http", "ws")}${path}?access_token=${encodeURIComponent(st.accessToken)}&dpop=${encodeURIComponent(proof)}`;
    const ws = new WebSocket(url);
    return await new Promise((res, rej) => {
      const t = setTimeout(() => rej(new Error("no ack")), 15000);
      ws.onmessage = (ev) => {
        const f = JSON.parse(ev.data);
        if (f.op === "message.ack" || f.op === "error") {
          clearTimeout(t);
          ws.close();
          res(f);
        }
      };
      ws.onopen = () =>
        ws.send(JSON.stringify({ op: "message.send", id: "1", d: { conversation_id: cid, ciphertext: sealed.c, recipient_envelopes: [], action_assertion: env } }));
      ws.onerror = () => rej(new Error("ws error"));
    });
  }, cid);
  assert.equal(ack.op, "message.ack", JSON.stringify(ack));
  assert.ok("grace" in ack.d);
  assert.equal(ack.d.grace, null);
  assert.ok(ack.d.assertion_id);
});

// Last: `make stop` must take down everything `make run` started.
test("make stop stops the web server, pulsed and the BAV", async () => {
  await b.browser.close();
  b = undefined;
  await stopStack();
  await assert.rejects(fetch(WEB + "/"), "web dev server still answering after make stop");
});
