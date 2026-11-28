// M24 end-to-end suite: web messaging against simulator peers (pulse-sim
// devices driven by the real pulse-client engine), verification badges,
// quick-send policy and the demo peer — all on the stack from `make run`.
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { createInterface } from "node:readline";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { ROOT, API, startStack, stopStack, newPrimary, newBrowser, enroll, pageApi, devEnv, startChat } from "./harness.mjs";

let primary, peer, b, page, conv;
let tamper = false;
// Second MITM mode: withhold grace frames, then release them later.
let holdGrace = false;
const held = [];
const sockets = new Set();
function releaseHeld() {
  for (const m of held.splice(0)) for (const ws of sockets) try { ws.send(m); } catch { /* closed */ }
}

before(async () => {
  await startStack();
  primary = await newPrimary(); // the web user's own phone (PRIMARY)
  peer = await newPrimary(); // another person, on a simulated phone
  b = await newBrowser({ isUserVerified: true });
  page = b.page;
  if (process.env.E2E_DEBUG) {
    page.on("console", (m) => console.log("[page]", m.text()));
    page.on("pageerror", (e) => console.log("[pageerror]", e));
    page.on("crash", () => console.log("[crash]"));
  }
  // A man-in-the-middle on the delivery socket, armed by one test only:
  // it corrupts one byte of the sealed content of forwarded messages.
  await page.routeWebSocket(/\/v1\/ws/, (ws) => {
    const server = ws.connectToServer();
    sockets.add(ws);
    server.onMessage((m) => {
      if (holdGrace && typeof m === "string" && m.includes('"message.new"') && m.includes("MESSAGE_SEND_GRACE")) {
        held.push(m);
        return;
      }
      if (tamper && typeof m === "string" && m.includes('"message.new"')) {
        const f = JSON.parse(m);
        const c = f.d.sealed_content;
        const i = Math.floor(c.length / 2);
        f.d.sealed_content = c.slice(0, i) + (c[i] === "A" ? "B" : "A") + c.slice(i + 1);
        m = JSON.stringify(f);
      }
      ws.send(m);
    });
    ws.onMessage((m) => server.send(m));
  });
  await enroll(page, primary);
});

after(async () => {
  await b?.browser.close();
  await stopStack();
});

const peerClient = (...args) => peer.cli("client", "--", ...args);

/** Messages rendered in the open chat. */
const bubbles = () => page.getByTestId("msg");
const bubble = (text) => page.getByTestId("msg").filter({ hasText: text });

async function openChat() {
  await page.getByTestId("nav-chat").click();
  await page.locator(`[data-testid="conv"][data-conversation-id="${conv}"] [data-testid="open-conv"]`).click();
  await page.getByTestId("chat").waitFor();
}

async function webSend(text) {
  await page.getByTestId("msg-draft").fill(text);
  await page.getByTestId("msg-send").click();
}

async function peerReceives(text, timeout = 20_000) {
  const end = Date.now() + timeout;
  while (Date.now() < end) {
    await peerClient("sync");
    const tl = await peerClient("timeline", "--conversation", conv);
    const e = tl.entries.find((x) => x.direction === "IN" && x.text === text);
    if (e) return e;
    await new Promise((r) => setTimeout(r, 500));
  }
  throw new Error(`peer never verified "${text}"`);
}

test("web and simulator exchange messages; each side shows verified only after local verification", async () => {
  conv = await startChat(page, peer.user_id);
  await peer.cli("accept", "--conversation", conv);
  await openChat();

  await webSend("hello from the browser");
  await bubble("hello from the browser").waitFor({ timeout: 20_000 });
  assert.equal(await page.getByTestId("msg-draft").inputValue(), "");
  // The simulator verifies it (§7.3) before showing it as verified.
  const e = await peerReceives("hello from the browser");
  assert.equal(e.badge, "Biometrically verified");

  await peerClient("send", "--conversation", conv, "--text", "hi from the phone", "--biometric-ok");
  const inb = bubble("hi from the phone");
  await inb.waitFor({ timeout: 20_000 });
  assert.equal(await inb.getAttribute("data-badge"), "verified");
  assert.match(await inb.getAttribute("aria-label"), /biometrically verified$/);
  // Rendered only from the verified local record, which carries its evidence tuple.
  const mid = await inb.getAttribute("data-message-id");
  const rec = await page.evaluate(async (id) => (await window.pulseDev.messaging.allMessages()).find((m) => m.message_id === id), mid);
  assert.ok(rec.evidence && rec.evidence.p && rec.evidence.k_c, "evidence tuple persisted");
  assert.match(rec.digest, /^sha256:[0-9a-f]{64}$/);
});

test("grace messages from the simulator render with the grace badge, linked to the anchor, never a shield", async () => {
  const r = await peerClient("quick-send", "--conversation", conv, "--text", "anchor msg", "--text", "grace follow-up", "--biometric-ok");
  assert.equal(r.sends[0].anchored, true, "the first send opened a chain");
  assert.equal(r.sends[1].mode, "grace");
  const g = bubble("grace follow-up");
  await g.waitFor({ timeout: 20_000 });
  assert.equal(await g.getAttribute("data-badge"), "grace");
  assert.match(await g.getAttribute("aria-label"), /grace, linked to verified message$/);
  assert.equal(await g.getByTestId("badge-text").textContent(), "Grace · linked to verified message");
  assert.equal(await g.getByTestId("badge-glyph").getAttribute("data-glyph"), "link");
  assert.equal(await g.locator('[data-icon="shield"]').count(), 0, "never a shield on grace");
  // The chain-link points at the verified anchor.
  const href = await g.getByTestId("anchor-link").getAttribute("href");
  const anchor = page.locator(href);
  assert.equal(await anchor.getAttribute("data-badge"), "verified");
  assert.match(await anchor.textContent(), /anchor msg/);

  // Badge states differ by text and glyph, not colour only.
  const v = bubble("anchor msg");
  assert.equal(await v.getByTestId("badge-glyph").getAttribute("data-glyph"), "shield");
  assert.equal(await v.getByTestId("badge-text").textContent(), "Biometrically verified");
  assert.notEqual(await v.getByTestId("badge-glyph").getAttribute("data-glyph"), await g.getByTestId("badge-glyph").getAttribute("data-glyph"));
  assert.notEqual(await v.getByTestId("badge-text").textContent(), await g.getByTestId("badge-text").textContent());
});

test("setting quick-send Off from the web ends the simulator's live chain", async () => {
  const p = spawn(
    peer.bin,
    ["client", "--url", API, "--state", peer.state, "--", "quick-send", "--conversation", conv, "--text", "chain start", "--biometric-ok", "--stdin"],
    { env: devEnv(), stdio: ["pipe", "pipe", "inherit"] },
  );
  const lines = createInterface({ input: p.stdout });
  const it = lines[Symbol.asyncIterator]();
  const sendLine = async (t) => {
    p.stdin.write(t + "\n");
    const { value } = await it.next();
    return JSON.parse(value);
  };
  try {
    const g1 = await sendLine("live grace 1");
    assert.equal(g1.mode, "grace", JSON.stringify(g1));
    await bubble("live grace 1").waitFor({ timeout: 20_000 });

    await page.getByTestId("nav-settings").click();
    await page.getByTestId("qs-scope").selectOption(conv);
    await page.getByTestId("qs-off").check();
    await page.getByTestId("qs-save").click();
    await page.getByTestId("qs-msg").filter({ hasText: "Saved" }).waitFor({ timeout: 20_000 });

    const g2 = await sendLine("after off");
    assert.notEqual(g2.mode, "grace", "the next grace send must fail: " + JSON.stringify(g2));
    assert.equal(g2.anchored, false, "Off: no new grant");
  } finally {
    p.stdin.end();
    await new Promise((r) => p.on("exit", r));
  }
  const info = await pageApi(page, "GET", `/v1/conversations/${conv}/grace`);
  assert.deepEqual([info.body.own_policy.x, info.body.own_policy.y], [0, 0]);
  await openChat();
  await bubble("after off").waitFor({ timeout: 20_000 });
  assert.equal(await bubble("after off").getAttribute("data-badge"), "verified");
});

async function saveQuickSend(mode) {
  await page.getByTestId("nav-settings").click();
  await page.getByTestId("qs-scope").selectOption(conv);
  await page.getByTestId(`qs-${mode}`).check();
  await page.getByTestId("qs-save").click();
  await page.getByTestId("qs-msg").filter({ hasText: "Saved" }).waitFor({ timeout: 20_000 });
}

async function waitReport(mid, timeout = 20_000) {
  const end = Date.now() + timeout;
  while (Date.now() < end) {
    const rep = await page.evaluate(
      async (id) => (await window.pulseDev.messaging.reports()).find((r) => r.message_id === id) ?? null,
      mid,
    );
    if (rep) return rep;
    await new Promise((res) => setTimeout(res, 300));
  }
  throw new Error(`no drop report for ${mid}`);
}

test("grace is checked against the browser's own policy, not the server's claim (MITM ignores the signed Off)", async () => {
  await saveQuickSend("default"); // real: server and browser both at 60 s / 5
  // A compromised server: it acknowledges the signed Off without applying
  // it, and keeps reporting a looser policy for this chat.
  const fakePolicy = (r) =>
    r.request().method() === "POST"
      ? r.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ ok: true }) })
      : r.continue();
  const loose = async (r) => {
    const resp = await r.fetch();
    const body = await resp.json();
    body.own_policy = { ...(body.own_policy ?? {}), x: 120, y: 10, policy_version: 1_000_000 };
    await r.fulfill({ response: resp, body: JSON.stringify(body) });
  };
  await page.route("**/v1/grace/policy", fakePolicy);
  await page.route(`**/v1/conversations/${conv}/grace`, loose);
  let r;
  try {
    await saveQuickSend("off");
    const local = await page.evaluate((c) => window.pulseDev.messaging.localPolicy(c), conv);
    assert.deepEqual([local.x, local.y], [0, 0], "the signed Off is the browser's own copy");
    // A looser server report is never adopted (tighten-only sync).
    await page.evaluate((c) => window.pulseDev.messaging.graceInfo(c), conv);
    const after = await page.evaluate((c) => window.pulseDev.messaging.localPolicy(c), conv);
    assert.deepEqual([after.x, after.y], [0, 0]);

    // The real server never saw the Off: it grants a chain and forwards grace.
    r = await peerClient("quick-send", "--conversation", conv, "--text", "mitm anchor", "--text", "mitm grace", "--biometric-ok");
    assert.equal(r.sends[0].anchored, true, JSON.stringify(r));
    assert.equal(r.sends[1].mode, "grace", JSON.stringify(r));
    await openChat();
    await bubble("mitm anchor").waitFor({ timeout: 20_000 });
    assert.equal(await bubble("mitm anchor").getAttribute("data-badge"), "verified");
    const rep = await waitReport(r.sends[1].sent.message_id);
    assert.equal(rep.code, "GRACE_POLICY_EXCEEDED", JSON.stringify(rep));
  } finally {
    await page.unroute("**/v1/grace/policy", fakePolicy);
    await page.unroute(`**/v1/conversations/${conv}/grace`, loose);
  }
  await new Promise((res) => setTimeout(res, 2500)); // redelivery stays dropped
  assert.equal(await page.locator(`[data-message-id="${r.sends[1].sent.message_id}"]`).count(), 0);
  assert.equal(await page.getByText("mitm grace").count(), 0);
});

test("a grace item forwarded after the web signed Off is reported and never rendered", async () => {
  await saveQuickSend("default");
  // Withhold grace frames on the delivery socket until after the Off.
  holdGrace = true;
  const p = spawn(
    peer.bin,
    ["client", "--url", API, "--state", peer.state, "--", "quick-send", "--conversation", conv, "--text", "held anchor", "--biometric-ok", "--stdin"],
    { env: devEnv(), stdio: ["pipe", "pipe", "inherit"] },
  );
  const it = createInterface({ input: p.stdout })[Symbol.asyncIterator]();
  let g;
  try {
    await openChat();
    await bubble("held anchor").waitFor({ timeout: 20_000 });
    p.stdin.write("held grace\n");
    g = JSON.parse((await it.next()).value);
    assert.equal(g.mode, "grace", JSON.stringify(g));
    const end = Date.now() + 20_000;
    while (!held.some((m) => m.includes(g.sent.message_id)) && Date.now() < end) await new Promise((res) => setTimeout(res, 200));
    assert.ok(held.some((m) => m.includes(g.sent.message_id)), "the MITM withheld the grace frame");
    await saveQuickSend("off"); // real Off: ends the browser's local chains
  } finally {
    p.stdin.end();
    await new Promise((res) => p.on("exit", res));
    holdGrace = false;
    releaseHeld();
  }
  const rep = await waitReport(g.sent.message_id);
  assert.match(rep.code, /GRACE_CHAIN_ENDED|GRACE_POLICY_EXCEEDED/, JSON.stringify(rep));
  await openChat();
  assert.equal(await page.getByText("held grace").count(), 0);
  await saveQuickSend("default");
});

test("a transient ledger fetch failure is retried, not reported as a verification failure", async () => {
  let failed = 0;
  const blip = (r) => (failed < 3 ? (failed++, r.fulfill({ status: 503, contentType: "application/problem+json", body: '{"code":"UNAVAILABLE"}' })) : r.continue());
  await page.route(`**/v1/users/${peer.user_id}/credentials`, blip);
  try {
    const sent = await peerClient("send", "--conversation", conv, "--text", "survives a network blip", "--biometric-ok");
    await openChat();
    await bubble("survives a network blip").waitFor({ timeout: 30_000 });
    assert.equal(await bubble("survives a network blip").getAttribute("data-badge"), "verified");
    assert.ok(failed >= 1, "the blip was exercised");
    const reps = await page.evaluate(() => window.pulseDev.messaging.reports());
    assert.ok(!reps.some((x) => x.message_id === sent.message_id), "no drop report for a transient error");
  } finally {
    await page.unroute(`**/v1/users/${peer.user_id}/credentials`, blip);
  }
});

test("UV=false blocks message send from the web; the draft is kept and nothing is submitted", async () => {
  await openChat();
  const before = await bubbles().count();
  let posted = 0;
  const onReq = (r) => r.method() === "POST" && r.url().endsWith("/v1/messages") && posted++;
  page.on("request", onReq);
  await b.setUV(false);
  try {
    await webSend("must not be sent (uv false)");
    await page.getByTestId("msg-error").waitFor({ timeout: 20_000 });
    assert.match(await page.getByTestId("msg-error").textContent(), /cancelled|UV/i);
    assert.equal(await page.getByTestId("pending-msg").getAttribute("data-badge"), "needs-verification");
  } finally {
    await b.setUV(true);
    page.off("request", onReq);
  }
  assert.equal(posted, 0, "no message submitted without a UV assertion");
  assert.equal(await page.getByTestId("msg-draft").inputValue(), "must not be sent (uv false)");
  assert.equal(await bubbles().count(), before);
  await new Promise((r) => setTimeout(r, 1500));
  const tl = await peerClient("timeline", "--conversation", conv);
  assert.ok(!tl.entries.some((x) => x.text === "must not be sent (uv false)"));
  await page.getByTestId("msg-draft").fill("");
});

test("an invalid forwarded message is dropped, reported and never rendered", async () => {
  tamper = true;
  let mid;
  try {
    const sent = await peerClient("send", "--conversation", conv, "--text", "tampered in transit", "--biometric-ok");
    mid = sent.message_id;
    await page.waitForFunction(
      async (id) => (await window.pulseDev.messaging.reports()).some((r) => r.message_id === id),
      mid,
      { timeout: 20_000, polling: 500 },
    );
  } finally {
    tamper = false;
  }
  await new Promise((r) => setTimeout(r, 2500)); // redelivery after the MITM is off stays dropped
  assert.equal(await page.locator(`[data-message-id="${mid}"]`).count(), 0);
  assert.equal(await page.getByText("tampered in transit").count(), 0);
  // The channel still works for authentic messages afterwards.
  await peerClient("send", "--conversation", conv, "--text", "authentic again", "--biometric-ok");
  await bubble("authentic again").waitFor({ timeout: 20_000 });
  // Settings: the report is listed, the activity list shows verified items.
  await page.getByTestId("nav-settings").click();
  await page.getByTestId("report").first().waitFor();
  assert.ok((await page.getByTestId("activity-item").count()) >= 4);
  assert.ok((await page.getByTestId("device").count()) >= 2);
});

test("default scope: Off signed for all chats binds every chat locally, even one the server reported as 60/5 just before", async () => {
  // A fresh web user on a fresh browser: no per-chat policy was ever signed
  // here, so the only local record after the Off is `policy:default`.
  const primary2 = await newPrimary();
  const b2 = await newBrowser({ isUserVerified: true });
  const p2 = b2.page;
  const reportOn = async (mid, timeout = 20_000) => {
    const end = Date.now() + timeout;
    while (Date.now() < end) {
      const rep = await p2.evaluate(async (id) => (await window.pulseDev.messaging.reports()).find((r) => r.message_id === id) ?? null, mid);
      if (rep) return rep;
      await new Promise((res) => setTimeout(res, 300));
    }
    throw new Error(`no drop report for ${mid}`);
  };
  try {
    await enroll(p2, primary2);
    const conv2 = await startChat(p2, peer.user_id);
    assert.notEqual(conv2, conv);
    await peer.cli("accept", "--conversation", conv2);
    const open2 = async () => {
      await p2.getByTestId("nav-chat").click();
      await p2.locator(`[data-testid="conv"][data-conversation-id="${conv2}"] [data-testid="open-conv"]`).click();
      await p2.getByTestId("chat").waitFor();
    };
    await open2();
    await p2.getByTestId("msg-draft").fill("second browser says hi");
    await p2.getByTestId("msg-send").click();
    await p2.getByTestId("msg").filter({ hasText: "second browser says hi" }).waitFor({ timeout: 20_000 });

    // Before any signature the built-in default applies.
    const before = await p2.evaluate((c) => window.pulseDev.messaging.localPolicy(c), conv2);
    assert.deepEqual([before.x, before.y], [60, 5]);

    // A compromised server: it acknowledges the signed Off without applying
    // it, so it keeps reporting 60/5, granting chains and forwarding grace.
    let signedOff = 0;
    const fakePolicy = (r) =>
      r.request().method() === "POST"
        ? (signedOff++, r.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ ok: true }) }))
        : r.continue();
    await p2.route("**/v1/grace/policy", fakePolicy);
    await p2.getByTestId("nav-settings").click();
    assert.equal(await p2.getByTestId("qs-scope").inputValue(), "default", "All chats (default) is the preselected scope");
    await p2.getByTestId("qs-off").check();
    await p2.getByTestId("qs-save").click();
    await p2.getByTestId("qs-msg").filter({ hasText: "Saved" }).waitFor({ timeout: 20_000 });
    assert.equal(signedOff, 1, "one GRACE_POLICY_SET was signed and submitted");

    const local = await p2.evaluate((c) => window.pulseDev.messaging.localPolicy(c), conv2);
    assert.deepEqual([local.x, local.y], [0, 0], "Off for all chats is this chat's local policy");
    // The server still reports 60/5 for this chat; reading it again (as the
    // chat view and the settings page do) must not loosen the signed Off.
    const info = await p2.evaluate((c) => window.pulseDev.messaging.graceInfo(c), conv2);
    assert.deepEqual([info.own_policy.x, info.own_policy.y], [60, 5], "the server never applied the Off");
    const after = await p2.evaluate((c) => window.pulseDev.messaging.localPolicy(c), conv2);
    assert.deepEqual([after.x, after.y], [0, 0]);
    // No server-synced record may stand in for a per-chat signature.
    const keys = await p2.evaluate(() => window.pulseDev.messaging.policyRecords());
    assert.deepEqual(keys.signed.map((k) => k.scope), ["default"], JSON.stringify(keys));

    const r = await peer.cli("client", "--", "quick-send", "--conversation", conv2, "--text", "default-off anchor", "--text", "default-off grace", "--biometric-ok");
    assert.equal(r.sends[0].anchored, true, JSON.stringify(r));
    assert.equal(r.sends[1].mode, "grace", JSON.stringify(r));
    await open2();
    const anchor = p2.getByTestId("msg").filter({ hasText: "default-off anchor" });
    await anchor.waitFor({ timeout: 20_000 });
    assert.equal(await anchor.getAttribute("data-badge"), "verified");
    const rep = await reportOn(r.sends[1].sent.message_id);
    assert.equal(rep.code, "GRACE_POLICY_EXCEEDED", JSON.stringify(rep));
    await new Promise((res) => setTimeout(res, 2500)); // redelivery stays dropped
    assert.equal(await p2.locator(`[data-message-id="${r.sends[1].sent.message_id}"]`).count(), 0);
    assert.equal(await p2.getByText("default-off grace").count(), 0);

    // Honest server: the same default-scope Off, really applied, stops the
    // simulator from getting a grant in this chat at all.
    await p2.unroute("**/v1/grace/policy", fakePolicy);
    await p2.getByTestId("nav-settings").click();
    await p2.getByTestId("qs-off").check();
    await p2.getByTestId("qs-save").click();
    await p2.getByTestId("qs-msg").filter({ hasText: "Saved" }).waitFor({ timeout: 20_000 });
    const srv = await pageApi(p2, "GET", `/v1/conversations/${conv2}/grace`);
    assert.deepEqual([srv.body.own_policy.x, srv.body.own_policy.y, srv.body.own_policy.scope], [0, 0, "default"]);
    const r2 = await peer.cli("client", "--", "quick-send", "--conversation", conv2, "--text", "really off 1", "--text", "really off 2", "--biometric-ok");
    assert.equal(r2.sends[0].anchored, false, JSON.stringify(r2));
    assert.notEqual(r2.sends[1].mode, "grace", JSON.stringify(r2));
    await open2();
    for (const t of ["really off 1", "really off 2"]) {
      const m = p2.getByTestId("msg").filter({ hasText: t });
      await m.waitFor({ timeout: 20_000 });
      assert.equal(await m.getAttribute("data-badge"), "verified");
    }
    assert.deepEqual(await p2.evaluate(async (c) => { const p = await window.pulseDev.messaging.localPolicy(c); return [p.x, p.y]; }, conv2), [0, 0]);
  } finally {
    await b2.browser.close();
  }
});

test("quick-send Custom stays selected after saving, leaving Settings and reloading", async () => {
  const check = async () => {
    await page.getByTestId("nav-settings").click();
    await page.getByTestId("qs-scope").selectOption(conv);
    await page.waitForFunction(() => document.querySelector('[data-testid="qs-custom"]')?.checked === true, null, { timeout: 10_000 });
    assert.equal(await page.getByTestId("qs-x").inputValue(), "30");
    assert.equal(await page.getByTestId("qs-y").inputValue(), "3");
  };
  await page.getByTestId("nav-settings").click();
  await page.getByTestId("qs-scope").selectOption(conv);
  await page.getByTestId("qs-custom").check();
  await page.getByTestId("qs-x").fill("30");
  await page.getByTestId("qs-y").fill("3");
  await page.getByTestId("qs-save").click();
  await page.getByTestId("qs-msg").filter({ hasText: "Saved" }).waitFor({ timeout: 20_000 });
  await page.getByTestId("nav-chat").click();
  await check();
  await page.reload();
  await check();
});

test("make demo-peer: a web user exchanges verified messages with the demo peer", async () => {
  const state = join(mkdtempSync(join(tmpdir(), "pulse-demopeer-")), "peer.json");
  const dp = spawn("make", ["-s", "demo-peer", `DEMO_PEER_URL=${API}`, `DEMO_PEER_STATE=${state}`, `DEMO_PEER_FROM=${primary.user_id}`], {
    cwd: ROOT,
    stdio: ["ignore", "pipe", "inherit"],
    detached: true,
  });
  try {
    const first = await createInterface({ input: dp.stdout })[Symbol.asyncIterator]().next();
    const { user_id } = JSON.parse(first.value);
    assert.match(user_id, /^usr_/);
    await startChat(page, user_id);
    // The peer accepts the request; the first send needs an accepted chat.
    await page.getByTestId("chat-request").waitFor({ state: "detached", timeout: 30_000 });
    await webSend("hi demo peer");
    await bubble("hi demo peer").waitFor({ timeout: 20_000 });
    const reply = bubble("echo: hi demo peer");
    await reply.waitFor({ timeout: 30_000 });
    assert.equal(await reply.getAttribute("data-badge"), "verified");
    assert.equal(await reply.getAttribute("data-dir"), "in");
  } finally {
    try {
      process.kill(-dp.pid, "SIGTERM");
    } catch {}
  }
});
