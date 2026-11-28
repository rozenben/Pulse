// PUB1: public review mode, driven end to end through scripts/review-public.sh
// with a simulated public origin (no tunnel in CI): Chromium resolves
// pulse-review.test to the local gate, which serves TLS with a throwaway
// self-signed certificate that this Chromium instance trusts by SPKI pin. So
// WebAuthn, DPoP htu, Secure cookies and the service worker all run against a
// non-localhost https origin exactly as they would behind the tunnel.
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { execFile, spawn } from "node:child_process";
import { promisify } from "node:util";
import { join } from "node:path";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { connect as tlsConnect } from "node:tls";
import { chromium, ROOT } from "./harness.mjs";

const run = promisify(execFile);
const PORT = Number(process.env.PULSE_E2E_REVIEW_PORT ?? 8543);
const HOST = "pulse-review.test";
const ORIGIN = `https://${HOST}:${PORT}`;
// A second public origin: what the next Cloudflare quick tunnel would be.
const HOST2 = "pulse-review-next.test";
const ORIGIN2 = `https://${HOST2}:${PORT}`;
const LOCAL = `https://127.0.0.1:${PORT}`;
// The test's own Node fetches go to the self-signed local gate.
process.env.NODE_TLS_REJECT_UNAUTHORIZED = "0";
const TLS_DIR = mkdtempSync(join(tmpdir(), "pulse-review-tls-"));
const CERT = join(TLS_DIR, "cert.pem");
const KEY = join(TLS_DIR, "key.pem");
let SPKI = "";
const PASSWORD = "e2e-review-" + Math.random().toString(36).slice(2, 12);
const RUN_DIR = join(ROOT, ".dev", "run-stack-public-e2e");
// The test's own helper state: it must never retire a real review's accounts.
const STATE_DIR = join(ROOT, ".dev", "review-public-e2e");
const env = {
  ...process.env,
  PULSE_ENV: "dev",
  PULSE_RUN_WEB_PORT: "5373",
  PULSE_RUN_API_PORT: "8280",
  PULSE_RUN_BAV_PORT: "7671",
  PULSE_RUN_DIR: RUN_DIR,
  PULSE_REVIEW_PORT: String(PORT),
  PULSE_REVIEW_TUNNEL: "none",
  PULSE_REVIEW_TRUSTED_PROXY: "ngrok", // model visitor IPs via the last X-Forwarded-For hop
  PULSE_REVIEW_STATE: STATE_DIR,
  PULSE_REVIEW_PUBLIC_URL: ORIGIN,
  PULSE_REVIEW_PASSWORD: PASSWORD,
  PULSE_REVIEW_NONINTERACTIVE: "1",
  PULSE_RUN_SKIP_BUILD: "1",
  PULSE_REVIEW_TLS_CERT: CERT,
  PULSE_REVIEW_TLS_KEY: KEY,
};

async function makeCert() {
  await run("openssl", ["req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-keyout", KEY,
    "-out", CERT, "-days", "2", "-subj", `/CN=${HOST}`, "-addext", `subjectAltName=DNS:${HOST},DNS:${HOST2}`]);
  const { stdout } = await run("bash", ["-c",
    `openssl x509 -in "${CERT}" -pubkey -noout | openssl pkey -pubin -outform der | openssl dgst -sha256 -binary | base64`]);
  SPKI = stdout.trim();
}

/** Raw WebSocket upgrade (fetch forbids Upgrade headers); returns the status code. */
function wsUpgradeStatus(headers = "", full = false) {
  return new Promise((res, rej) => {
    const s = tlsConnect({ host: "127.0.0.1", port: PORT, servername: HOST, rejectUnauthorized: false }, () => {
      s.write(`GET /v1/ws HTTP/1.1\r\nHost: ${HOST}:${PORT}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n` +
        `Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n${headers}\r\n`);
    });
    let buf = "";
    s.on("data", (d) => { buf += d; });
    setTimeout(() => { s.destroy(); res(full ? { status: Number(buf.split(" ")[1]), text: buf } : Number(buf.split(" ")[1])); }, 700);
    s.once("error", rej);
  });
}
const phone = () => "+44770" + String(Math.floor(1e6 + Math.random() * 8.9e6));
let users = [];

async function startReview(extra = {}) {
  const p = spawn("bash", ["scripts/review-public.sh"], { cwd: ROOT, env: { ...env, ...extra }, stdio: ["ignore", "pipe", "pipe"] });
  let out = "";
  p.stdout.on("data", (d) => (out += d));
  p.stderr.on("data", (d) => (out += d));
  const code = await new Promise((res) => p.on("exit", res));
  if (code !== 0) throw new Error("review-public.sh failed:\n" + out);
  return out;
}

/** A phone browser. `cookies` models the same browser coming back (its review cookie) with the app's own storage gone. */
async function newPhone({ cookies } = {}) {
  // Talk to the local gate directly, never via an outbound proxy from the environment.
  const benv = Object.fromEntries(Object.entries(process.env).filter(([k]) => !/proxy/i.test(k)));
  const browser = await chromium.launch({
    env: benv,
    args: [`--host-resolver-rules=MAP ${HOST} 127.0.0.1, MAP ${HOST2} 127.0.0.1`, `--ignore-certificate-errors-spki-list=${SPKI}`, "--no-proxy-server"],
  });
  const context = await browser.newContext({
    viewport: { width: 390, height: 844 },
    isMobile: true,
    hasTouch: true,
    userAgent: "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0 Mobile Safari/537.36",
    ...(cookies ? { storageState: { cookies, origins: [] } } : {}),
  });
  const page = await context.newPage();
  // No basic-auth credentials: the browser meets the gate's password-only page.
  let dialog = false;
  page.on("dialog", () => { dialog = true; });
  const goto = page.goto.bind(page);
  page.goto = async (url, opts) => {
    const r = await goto(url, opts);
    const pw = page.locator('form[action="/__review/login"] input[type="password"]');
    if (await pw.count()) {
      assert.equal(await page.locator('input[name="username"], input[type="text"]').count(), 0, "password-only page");
      await pw.fill(PASSWORD);
      await Promise.all([page.waitForURL((u) => !u.pathname.startsWith("/__review/")), page.locator('button[type="submit"]').click()]);
      if (new URL(url).hash) await goto(url, opts);
    }
    assert.equal(dialog, false, "no browser auth dialog");
    return r;
  };
  if (process.env.E2E_DEBUG) page.on("console", (m) => console.log("[page]", m.text()));
  if (process.env.E2E_DEBUG) page.on("response", async (r) => { if (r.url().includes("/v1/")) console.log("[resp]", r.status(), r.url(), await r.text().catch(() => "")); });
  const cdp = await context.newCDPSession(page);
  await cdp.send("WebAuthn.enable");
  await cdp.send("WebAuthn.addVirtualAuthenticator", {
    options: { protocol: "ctap2", transport: "internal", hasResidentKey: true, hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true },
  });
  return { browser, context, page, cdp, phone: phone() };
}

/** Sign up like a visitor on a phone: no native app, nobody runs a CLI. */
async function signUp(u, origin = ORIGIN) {
  const { page } = u;
  await page.goto(origin + "/");
  await page.getByTestId("handle").fill(u.phone);
  await page.getByTestId("start").click();
  await page.getByTestId("otp").waitFor({ timeout: 90_000 });
  // The code is shown to this browser only (outbox scoped to its sign-up number).
  await page.getByTestId("dev-code-use").click({ timeout: 30_000 });
  await page.getByTestId("verify-otp").click();
  await page.getByTestId("display-name").fill(u.name ?? "Review Tester");
  await page.getByTestId("save-name").click();
  await page.getByTestId("enroll").click();
  // The auto-provisioned simulated primary approves this browser's link session.
  await page.locator('[data-testid="app-shell"][data-route="chats"]').waitFor({ timeout: 90_000 });
}

before(async () => {
  await makeCert();
  rmSync(STATE_DIR, { recursive: true, force: true });
  await startReview();
  users = [await newPhone(), await newPhone()];
});

after(async () => {
  for (const u of users) await u.browser.close().catch(() => {});
  await run("bash", ["scripts/stop.sh"], { cwd: ROOT, env });
});

test("without the review password every route returns 401", async () => {
  for (const p of ["/", "/index.html", "/manifest.webmanifest", "/sw.js", "/#/chats", "/v1/conversations", "/v1/ws",
    "/v1/dev/outbox", "/v1/dev/clock", "/v1/onboarding/sessions", "/healthz", "/assets/x.js"]) {
    for (const auth of [null, "Basic " + Buffer.from("review:wrong-password-1").toString("base64")]) {
      for (const method of ["GET", "POST"]) {
        // Wrong attempts come "through the tunnel" from another visitor IP so they do not lock out this host.
        const r = await fetch(LOCAL + p, { method, headers: { ...(auth ? { authorization: auth } : {}), "x-forwarded-for": "203.0.113.7" }, redirect: "manual" });
        assert.equal(r.status, 401, `${method} ${p} auth=${!!auth}`);
        assert.equal(r.headers.get("www-authenticate"), null, "never a basic-auth challenge");
      }
    }
  }
  // A WebSocket upgrade without the password is refused too.
  assert.equal(await wsUpgradeStatus(), 401);
  assert.equal(await wsUpgradeStatus("Authorization: Basic " + Buffer.from("x:nope-nope-nope").toString("base64") + "\r\n"), 401);
  const ok = await fetch(LOCAL + "/", { headers: { authorization: "Basic " + Buffer.from("x:" + PASSWORD).toString("base64") } });
  assert.equal(ok.status, 200);
});

test("password-only login page: wrong password, rate limit, cookie unlocks pages, API and WebSocket", async () => {
  const page = await fetch(LOCAL + "/chats", { headers: { accept: "text/html" } });
  const html = await page.text();
  assert.equal(page.status, 401);
  assert.equal(page.headers.get("www-authenticate"), null);
  assert.match(html, /type="password"/);
  assert.match(html, /Remember this device/);
  assert.doesNotMatch(html, /user ?name/i);
  const login = (pw, ip) => fetch(LOCAL + "/__review/login", { method: "POST", redirect: "manual",
    headers: { "content-type": "application/x-www-form-urlencoded", ...(ip ? { "x-forwarded-for": ip } : {}) },
    body: new URLSearchParams({ password: pw, next: "/chats", remember: "1" }) });
  const bad = await login("definitely-wrong-pw", "198.51.100.9");
  assert.equal(bad.status, 401);
  assert.equal(bad.headers.get("set-cookie"), null);
  let last;
  for (let i = 0; i < 10; i++) last = await login("definitely-wrong-pw", "198.51.100.9");
  assert.equal(last.status, 429, "wrong passwords are rate-limited");
  assert.equal((await login(PASSWORD, "198.51.100.9")).status, 429, "blocked IP stays blocked");
  const good = await login(PASSWORD);
  assert.equal(good.status, 303);
  assert.equal(good.headers.get("location"), "/chats");
  const sc = good.headers.get("set-cookie");
  assert.match(sc, /HttpOnly/i);
  assert.match(sc, /Secure/i);
  assert.match(sc, /SameSite=Lax/i);
  const cookie = sc.split(";")[0];
  assert.equal((await fetch(LOCAL + "/", { headers: { cookie } })).status, 200);
  const api = await fetch(LOCAL + "/v1/conversations", { headers: { cookie } });
  assert.doesNotMatch(await api.text(), /REVIEW_PASSWORD_REQUIRED/, "API reached pulsed");
  const ws = await wsUpgradeStatus(`Cookie: ${cookie}\r\n`, true);
  assert.doesNotMatch(ws.text, /REVIEW_PASSWORD_REQUIRED/, "WebSocket handshake passed the gate");
  const wsNo = await wsUpgradeStatus("", true);
  assert.match(wsNo.text, /REVIEW_PASSWORD_REQUIRED/);
});

test("the gate and auto-primaries refuse to start unless PULSE_ENV=dev", async () => {
  for (const e of ["prod", "production", ""]) {
    const bin = join(ROOT, ".dev", "bin", "pulse-review");
    await assert.rejects(
      run(bin, [], { env: { ...env, PULSE_ENV: e, PULSE_REVIEW_ADDR: "127.0.0.1:0", PULSE_REVIEW_AUTO_PRIMARY: "1" } }),
      (err) => err.code === 1 && /PULSE_ENV must be dev/.test(err.stderr),
    );
  }
  await assert.rejects(run("bash", ["scripts/review-public.sh"], { cwd: ROOT, env: { ...env, PULSE_ENV: "prod" } }),
    (err) => /only runs with PULSE_ENV=dev/.test(err.stderr));
  // The clock cannot be advanced through the public gate.
  const auth = { authorization: "Basic " + Buffer.from("x:" + PASSWORD).toString("base64") };
  const r = await fetch(LOCAL + "/v1/dev/clock/advance", { method: "POST", headers: auth, body: '{"seconds":86400}' });
  assert.equal(r.status, 403);
});

test("two people sign up on phones, find each other by number, exchange verified messages and save each other as contacts", async () => {
  const [a, b] = users;
  a.name = "דני כהן";
  await signUp(a);
  await signUp(b);
  a.signedUp = true;

  // The auto-provisioned primary's placeholder @username was replaced by one
  // generated from the Hebrew name typed at sign-up.
  await a.page.getByTestId("nav-settings").click();
  await a.page.getByTestId("profile-username").waitFor({ timeout: 15_000 });
  await a.page.waitForFunction(() => /^@דני_כהן_[a-z2-9]{4}$/.test(document.querySelector('[data-testid="profile-username"]')?.textContent ?? ""), null, { timeout: 15_000 });
  assert.equal(await a.page.getByTestId("profile-name").inputValue(), "דני כהן");
  await a.page.getByTestId("nav-chat").click();
  await a.page.locator('[data-testid="app-shell"][data-route="chats"]').waitFor();

  // The outbox page shows only this browser's own number.
  await b.page.goto(ORIGIN + "/#/outbox");
  await b.page.getByTestId("outbox-row").first().waitFor();
  const rcpts = await b.page.getByTestId("outbox-row").locator("td:first-child").allTextContents();
  assert.ok(rcpts.length > 0 && rcpts.every((t) => t.startsWith(b.phone)), "outbox scoped: " + rcpts.join(","));
  await b.page.goto(ORIGIN + "/#/chats");
  await b.page.locator('[data-testid="app-shell"][data-route="chats"]').waitFor();

  // A starts a chat with B by phone number.
  await a.page.getByTestId("new-chat").click();
  await a.page.getByTestId("peer-id").fill(b.phone);
  await a.page.getByTestId("start-chat").click();
  await a.page.getByTestId("chat").waitFor({ timeout: 20_000 });
  const conv = await a.page.getByTestId("chat").getAttribute("data-conversation-id");
  await a.page.getByTestId("msg-draft").fill("hello from phone A");
  await a.page.getByTestId("msg-send").click();
  await a.page.getByTestId("msg").filter({ hasText: "hello from phone A" }).waitFor({ timeout: 30_000 });

  // B accepts the request and sees the message as biometrically verified.
  const row = b.page.locator(`[data-testid="conv"][data-conversation-id="${conv}"]`);
  await row.waitFor({ timeout: 30_000 });
  if (await row.getByTestId("accept-conv").count()) await row.getByTestId("accept-conv").click();
  await row.getByTestId("open-conv").click();
  const inB = b.page.getByTestId("msg").filter({ hasText: "hello from phone A" });
  await inB.waitFor({ timeout: 30_000 });
  assert.equal(await inB.getAttribute("data-badge"), "verified");
  await b.page.getByTestId("msg-draft").fill("hi back from phone B");
  await b.page.getByTestId("msg-send").click();
  const inA = a.page.getByTestId("msg").filter({ hasText: "hi back from phone B" });
  await inA.waitFor({ timeout: 30_000 });
  assert.equal(await inA.getAttribute("data-badge"), "verified");

  // Each saves the other to their private Contacts by phone number; the
  // contact is discovered as "On Pulse".
  for (const [me, other] of [[a, b], [b, a]]) {
    await me.page.getByTestId("nav-contacts").click();
    await me.page.getByTestId("add-contact").click();
    await me.page.getByTestId("contact-name").fill("My contact");
    await me.page.getByTestId("contact-phone").fill(other.phone);
    await me.page.getByTestId("contact-save").click();
    await me.page.locator('[data-testid="contact-row"][data-on-pulse="1"]').first().waitFor({ timeout: 15_000 }).catch(async (e) => {
      throw new Error(e.message + "\nscreen: " + (await me.page.getByTestId("screen-contacts").textContent()) + " url: " + me.page.url());
    });
  }
});

/** Read an OTP straight from pulsed (bypassing the gate): models an attacker who somehow has the code. */
async function directOtp(ph) {
  const r = await fetch(`http://127.0.0.1:${env.PULSE_RUN_API_PORT}/v1/dev/outbox?order=desc&limit=20&recipient=${encodeURIComponent(ph)}`);
  const j = await r.json();
  const code = (j.entries ?? []).find((e) => e.kind === "otp")?.body?.code;
  assert.ok(code, "otp in direct outbox");
  return code;
}

/** Drive a browser that is NOT entitled to auto-approval; assert it is never linked. */
async function assertNotLinked(u, ph) {
  const { page } = u;
  await page.goto(ORIGIN + "/");
  await page.getByTestId("handle").fill(ph);
  await page.getByTestId("start").click();
  await page.getByTestId("otp").waitFor({ timeout: 90_000 });
  // The gate never shows this browser the code for a number it did not provision.
  await page.waitForTimeout(5000);
  assert.equal(await page.getByTestId("dev-code").count(), 0, "foreign OTP shown");
  const ob = await page.evaluate(() => fetch("/v1/dev/outbox?limit=100").then((r) => r.json()));
  assert.deepEqual(ob.entries, []);
  // Even with the code (obtained out of band), no auto-approval happens.
  await page.getByTestId("otp").fill(await directOtp(ph));
  await page.getByTestId("verify-otp").click();
  await page.getByTestId("display-name").fill("Not Me");
  await page.getByTestId("save-name").click();
  await page.getByTestId("enroll").click();
  await page.getByTestId("qr").waitFor({ timeout: 60_000 });
  await page.waitForTimeout(15_000);
  assert.equal(await page.locator('[data-testid="app-shell"]').count(), 0, "browser was linked");
  await page.getByTestId("qr").waitFor({ timeout: 1000 });
}

test("a different browser typing someone's number, or a number not created by the helper, is never auto-approved", async () => {
  const [a] = users;
  assert.ok(a.signedUp, "runs after the sign-up test");
  const intruder = await newPhone();
  const outsider = await newPhone();
  users.push(intruder, outsider);
  await assertNotLinked(intruder, a.phone);
  // An account created outside the helper (e.g. by a real primary / the CLI).
  const ext = phone();
  const st = join(mkdtempSync(join(tmpdir(), "pulse-ext-")), "p.json");
  await run("bash", ["-c", 'set -a; [ -f .dev/env ] && . ./.dev/env; set +a; exec .dev/bin/pulse-devprimary "$@"', "x",
    "create", "--url", `http://127.0.0.1:${env.PULSE_RUN_API_PORT}`, "--state", st, "--phone", ext],
    { cwd: ROOT, env: { ...env, PULSE_DEVPRIMARY_HTU_ORIGIN: ORIGIN } });
  await assertNotLinked(outsider, ext);
});

test("installable PWA: manifest, icons, service worker; never caches /v1/", async () => {
  const { page, cdp } = users[0];
  await page.goto(ORIGIN + "/#/settings");
  await page.getByTestId("install-hint").waitFor({ timeout: 20_000 });
  assert.equal(await page.getByTestId("install-hint").getAttribute("data-platform"), "android");
  await page.evaluate(() => navigator.serviceWorker.ready.then(() => true));
  await page.reload();
  await page.getByTestId("install-hint").waitFor({ timeout: 20_000 });
  const { installabilityErrors } = await cdp.send("Page.getInstallabilityErrors");
  assert.deepEqual(installabilityErrors, []);
  const m = await page.evaluate(() => fetch("/manifest.webmanifest", { credentials: "include" }).then((r) => r.json()));
  assert.equal(m.name, "Pulse");
  assert.equal(m.display, "standalone");
  assert.equal(m.start_url, "/#/chats");
  assert.equal(m.theme_color, "#6d4aff");
  for (const size of ["192x192", "512x512"]) assert.ok(m.icons.some((i) => i.sizes === size && i.purpose === "any"));
  assert.ok(m.icons.some((i) => i.purpose === "maskable"));
  for (const i of m.icons) {
    const ok = await page.evaluate((src) => fetch(src).then((r) => r.ok), i.src);
    assert.ok(ok, i.src);
  }
  assert.ok(await page.locator('link[rel="apple-touch-icon"]').count());
  assert.equal(await page.locator('meta[name="apple-mobile-web-app-capable"]').getAttribute("content"), "yes");

  // Use the API through the service-worker-controlled page, then inspect every cache.
  await page.goto(ORIGIN + m.start_url);
  await page.locator('[data-testid="app-shell"][data-route="chats"]').waitFor({ timeout: 20_000 });
  assert.ok(await page.evaluate(() => !!navigator.serviceWorker.controller), "page is controlled by the service worker");
  await page.getByTestId("nav-contacts").click();
  await page.getByTestId("screen-contacts").waitFor();
  const cached = await page.evaluate(async () => {
    const urls = [];
    for (const k of await caches.keys()) for (const r of await (await caches.open(k)).keys()) urls.push(r.url);
    return urls;
  });
  assert.ok(cached.length > 0, "the shell is cached");
  assert.ok(!cached.some((u) => new URL(u).pathname.startsWith("/v1")), "API responses cached: " + cached.join(", "));
});

// Reviewer scenario: stop public review, start it again, and sign up with a
// number that was used before. Runs last (it restarts the stack twice).
test("stop and start again: the same URL keeps a number with its browser; a new URL releases it", async () => {
  const [a] = users;
  assert.ok(a.signedUp, "runs after the sign-up test");
  const cookies = (await a.context.cookies(ORIGIN)).filter((c) => c.name === "pulse_review");
  assert.equal(cookies.length, 1, "review cookie");

  // --- Restart on the SAME public URL (an ngrok static domain). ---
  await run("bash", ["scripts/stop.sh"], { cwd: ROOT, env });
  let out = await startReview();
  assert.ok(!/were retired/.test(out), "same-origin restart retired accounts:\n" + out);

  // Someone else typing B's number is told why no code appears (no silent hang) and is never linked.
  // (B's number, not A's: the design allows 3 code requests per number per hour and A's are needed below.)
  const stranger = await newPhone();
  users.push(stranger);
  await stranger.page.goto(ORIGIN + "/");
  await stranger.page.getByTestId("handle").fill(users[1].phone);
  await stranger.page.getByTestId("start").click();
  const note = stranger.page.getByTestId("review-notice");
  await note.waitFor({ timeout: 90_000 });
  assert.equal(await note.getAttribute("data-code"), "NUMBER_IN_USE");
  assert.match(await note.textContent(), /different browser/);
  assert.equal(await stranger.page.getByTestId("dev-code").count(), 0);

  // The browser that created the account (same review cookie; the gate's
  // cookie key survived the restart) signs in again with the same number.
  const again = await newPhone({ cookies });
  users.push(again);
  again.phone = a.phone;
  await signUp(again);

  // --- Restart on a NEW public URL (the next Cloudflare quick tunnel). ---
  await run("bash", ["scripts/stop.sh"], { cwd: ROOT, env });
  out = await startReview({ PULSE_REVIEW_PUBLIC_URL: ORIGIN2 });
  assert.match(out, /2 review account\(s\) from an earlier run were retired/, out);
  // Nobody has a cookie or a usable passkey on the new origin: the same
  // number signs up from scratch, with a new passkey, and can use the app.
  const fresh = await newPhone();
  users.push(fresh);
  fresh.phone = a.phone;
  await signUp(fresh, ORIGIN2);
  // The retired account's chats did not come along: it is a new account.
  await fresh.page.locator('[data-testid="app-shell"][data-route="chats"]').waitFor({ timeout: 20_000 });
  await fresh.page.waitForTimeout(2000);
  assert.equal(await fresh.page.locator('[data-testid="conv"]').count(), 0);
});
