// M23 end-to-end suite: WebAuthn enrollment and gated social writes from
// the web client, against the stack started by `make run`.
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { ROOT, WEB, startStack, stopStack, newPrimary, newBrowser, enroll, gotoFeed, pageApi, myPosts, devEnv } from "./harness.mjs";
import { execFileSync } from "node:child_process";

let primary, b, page;

before(async () => {
  await startStack();
  primary = await newPrimary();
  b = await newBrowser({ isUserVerified: true });
  page = b.page;
  await enroll(page, primary);
  await gotoFeed(page);
});

after(async () => {
  await b?.browser.close();
  await stopStack(); // idempotent safety net if a test failed before the last one
});

async function postViaUI(text) {
  await page.getByTestId("post-draft").fill(text);
  await page.getByTestId("post-submit").click();
}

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

test("UV=true: enrolled browser posts, comments, reacts and edits after server acceptance", async () => {
  await postViaUI("hello from the browser");
  const post = page.getByTestId("post").filter({ hasText: "hello from the browser" });
  await post.waitFor({ timeout: 20_000 });
  assert.equal(await page.getByTestId("post-draft").inputValue(), "");

  await post.getByTestId("comment-draft").fill("first comment");
  await post.getByTestId("comment-submit").click();
  await post.getByTestId("comment-text").filter({ hasText: "first comment" }).waitFor({ timeout: 20_000 });

  const pid = await post.getAttribute("data-post-id");
  await post.getByTestId(`react-${pid}`).click();
  await page.waitForFunction((id) => document.querySelector(`[data-testid="reactions-${id}"]`)?.textContent === "1", pid, {
    timeout: 20_000,
  });

  await post.getByTestId("edit").click();
  await post.getByTestId("edit-text").fill("hello, edited");
  await post.getByTestId("save-edit").click();
  await page.getByTestId("post-text").filter({ hasText: "hello, edited" }).waitFor({ timeout: 20_000 });

  const posts = await myPosts(page);
  const p = posts.find((x) => x.post_id === pid);
  assert.equal(p.version, 2);
  assert.equal(p.biometric_verified, true);
  const creds = await pageApi(page, "GET", `/v1/users/${primary.user_id}/credentials`);
  assert.ok(creds.ok);
});

test("UV=false: the write is rejected and nothing is persisted", async () => {
  const before = (await myPosts(page)).length;
  await b.setUV(false);
  try {
    await postViaUI("should never appear (uv false)");
    await page.getByTestId("post-error").waitFor({ timeout: 20_000 });
    const msg = await page.getByTestId("post-error").textContent();
    assert.match(msg, /ASSERTION_UV_MISSING|cancelled/i);
  } finally {
    await b.setUV(true);
  }
  assert.equal((await myPosts(page)).length, before);
  assert.equal(await page.getByTestId("post-draft").inputValue(), "should never appear (uv false)");
  await page.getByTestId("post-draft").fill("");
});

test("a replayed captured request is rejected and creates nothing", async () => {
  let captured;
  const onReq = (req) => {
    if (req.url().endsWith("/v1/posts") && req.method() === "POST") captured = { req, headers: req.headers(), body: req.postData() };
  };
  page.on("request", onReq);
  await postViaUI("replay target");
  await page.getByTestId("post").filter({ hasText: "replay target" }).waitFor({ timeout: 20_000 });
  page.off("request", onReq);
  assert.ok(captured);
  const original = await (await captured.req.response()).json();
  assert.ok(original.post_id && original.assertion_id);
  assert.equal(original.replayed, undefined);
  const count = (await myPosts(page)).length;

  // Byte-identical replay: the DPoP proof (jti) was already used.
  const h = { "content-type": "application/json", authorization: captured.headers.authorization, dpop: captured.headers.dpop };
  const r1 = await fetch(WEB + "/v1/posts", { method: "POST", headers: h, body: captured.body });
  assert.equal(r1.status, 401);
  assert.equal((await r1.json()).code, "SESSION_INVALID");

  // Identical body with a fresh DPoP proof from the same browser: the
  // challenge is spent, so the BAV re-verifies the WebAuthn proof and hands
  // back the stored original result (D-7 / INV-10). Exactly one outcome:
  // 200, flagged as a replay, same assertion and same post; never a new one.
  const body = JSON.parse(captured.body);
  const r2 = await pageApi(page, "POST", "/v1/posts", body);
  assert.equal(r2.ok, true, `identical retry must return the original result, got ${r2.code}`);
  assert.equal(r2.body.replayed, true);
  assert.equal(r2.body.assertion_id, original.assertion_id);
  assert.equal(r2.body.post_id, original.post_id);
  assert.equal((await myPosts(page)).length, count);

  // The same spent challenge with a forged proof is not a retry: a
  // signature that does not verify is refused, not answered from the store.
  const forged = structuredClone(body);
  const sig = forged.action_assertion.signature;
  forged.action_assertion.signature = sig.slice(0, 20) + (sig[20] === "A" ? "B" : "A") + sig.slice(21);
  const r3 = await pageApi(page, "POST", "/v1/posts", forged);
  assert.equal(r3.ok, false);
  // (character 20 of the base64url DER lies inside r, so the encoding stays well-formed)
  assert.equal(r3.code, "ASSERTION_SIGNATURE_INVALID");

  // And the spent challenge cannot carry different content.
  const other = structuredClone(body);
  other.text = "replayed with other text";
  const r4 = await pageApi(page, "POST", "/v1/posts", other);
  assert.equal(r4.ok, false);
  assert.equal(r4.code, "ASSERTION_PAYLOAD_MISMATCH");
  assert.equal((await myPosts(page)).length, count);
});

test("a body tampered via route interception is rejected with ASSERTION_PAYLOAD_MISMATCH", async () => {
  const count = (await myPosts(page)).length;
  await page.route("**/v1/posts", async (route) => {
    const req = route.request();
    if (req.method() !== "POST") return route.continue();
    const body = JSON.parse(req.postData());
    body.text = "tampered in transit";
    await route.continue({ postData: JSON.stringify(body) });
  });
  try {
    await postViaUI("original text");
    await page.getByTestId("post-error").waitFor({ timeout: 20_000 });
    assert.equal((await page.getByTestId("post-error").textContent()).trim(), "ASSERTION_PAYLOAD_MISMATCH");
  } finally {
    await page.unroute("**/v1/posts");
  }
  assert.equal((await myPosts(page)).length, count);
  await page.getByTestId("post-draft").fill("");
});

test("a cancelled prompt keeps the draft and sends nothing", async () => {
  const sent = [];
  const onReq = (req) => req.url().endsWith("/v1/posts") && req.method() === "POST" && sent.push(req);
  page.on("request", onReq);
  await page.evaluate(() => {
    const orig = navigator.credentials.get.bind(navigator.credentials);
    navigator.credentials.get = async () => {
      navigator.credentials.get = orig; // one-shot
      throw new DOMException("The operation either timed out or was not allowed.", "NotAllowedError");
    };
  });
  await postViaUI("my unsent draft");
  await page.getByTestId("post-error").waitFor({ timeout: 10_000 });
  page.off("request", onReq);
  assert.match(await page.getByTestId("post-error").textContent(), /cancelled/i);
  assert.equal(await page.getByTestId("post-draft").inputValue(), "my unsent draft");
  assert.equal(sent.length, 0);
  // The draft survives a reload too.
  await page.reload();
  assert.equal(await page.getByTestId("post-draft").inputValue(), "my unsent draft");
  await page.getByTestId("post-draft").fill("");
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
