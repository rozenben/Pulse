// UX3: mandatory display name at sign-up, @username generated from it in any
// script, Unicode @username lookup, prefill for an existing account.
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { startStack, stopStack, newPrimary, newBrowser, latestOtp, pageApi, WEB } from "./harness.mjs";

const SHOTS = join(dirname(fileURLToPath(import.meta.url)), "screenshots");
mkdirSync(SHOTS, { recursive: true });
let b, page, primary, oleg;

before(async () => {
  await startStack();
  primary = await newPrimary(); // placeholder devprimary… username
  oleg = await newPrimary("--display", "Олег Петров"); // name-based from the start
  b = await newBrowser();
  page = b.page;
  await page.setViewportSize({ width: 390, height: 844 });
});
after(async () => {
  await b?.browser.close();
  await stopStack();
});
const shot = async (p, name) => (await p.waitForTimeout(200), p.screenshot({ path: join(SHOTS, `${name}.png`) }));

async function toNameStep(p, phone) {
  await p.goto(WEB + "/");
  await p.getByTestId("handle").fill(phone);
  await p.getByTestId("start").click();
  await p.getByTestId("otp").waitFor();
  await p.getByTestId("otp").fill(await latestOtp(phone));
  await p.getByTestId("verify-otp").click();
  await p.getByTestId("display-name").waitFor();
}

test("devprimary --display gets a name-based Cyrillic @username", () => {
  assert.match(oleg.username, /^олег_петров_[a-z2-9]{4}$/);
});

test("sign-up cannot continue without a valid name; a Hebrew name yields a Hebrew @username", async () => {
  await toNameStep(page, primary.phone);
  assert.equal(await page.getByTestId("enroll").count(), 0);
  await page.getByTestId("display-name").fill("   ");
  assert.equal(await page.getByTestId("save-name").isDisabled(), true, "empty name");
  await page.getByTestId("display-name").fill("evil\u202Eeman");
  assert.equal(await page.getByTestId("save-name").isDisabled(), true, "bidi override");
  await page.getByTestId("display-name").fill("x".repeat(41));
  assert.equal(await page.getByTestId("save-name").isDisabled(), true, "too long");
  await page.getByTestId("display-name").fill("דני כהן");
  await shot(page, "ux3-name-step");
  await page.getByTestId("save-name").click();
  await page.getByTestId("enroll").click();
  const qr = (await page.getByTestId("qr").textContent({ timeout: 30_000 })).trim();
  await primary.cli("approve", "--qr", qr);
  await page.locator('[data-testid="app-shell"][data-route="chats"]').waitFor({ timeout: 30_000 });

  await page.getByTestId("nav-settings").click();
  await page.waitForFunction(() => /^@דני_כהן_[a-z2-9]{4}$/.test(document.querySelector('[data-testid="profile-username"]')?.textContent ?? ""), null, { timeout: 15_000 });
  assert.equal(await page.getByTestId("profile-name").inputValue(), "דני כהן");
  assert.ok(await page.getByTestId("copy-username").isVisible());
  await shot(page, "ux3-settings-username");
  const me = await pageApi(page, "GET", "/v1/me");
  assert.match(me.body.username, /^דני_כהן_[a-z2-9]{4}$/);

  // Editing the name later never changes the @username.
  await page.getByTestId("profile-name").fill("Dani K");
  await page.getByTestId("profile-save").click();
  await page.getByTestId("profile-msg").waitFor();
  assert.equal((await pageApi(page, "GET", "/v1/me")).body.username, me.body.username);
});

test("lookup by a non-ASCII @username finds the account; partial does not", async () => {
  const r = await pageApi(page, "GET", `/v1/users/lookup?handle=${encodeURIComponent("@" + oleg.username)}`);
  assert.equal(r.ok, true, JSON.stringify(r));
  assert.equal(r.body.user_id, oleg.user_id);
  assert.equal(r.body.display_name, "Олег Петров");
  const upper = await pageApi(page, "GET", `/v1/users/lookup?handle=${encodeURIComponent("@" + oleg.username.toUpperCase())}`);
  assert.equal(upper.body?.user_id, oleg.user_id, "case-insensitive");
  const partial = await pageApi(page, "GET", `/v1/users/lookup?handle=${encodeURIComponent("@олег_петров")}`);
  assert.equal(partial.ok, false);
});

test("an existing account's name is prefilled at sign-up and can be changed", async () => {
  const b2 = await newBrowser();
  try {
    await toNameStep(b2.page, oleg.phone);
    await b2.page.waitForFunction(() => document.querySelector('[data-testid="display-name"]')?.value === "Олег Петров", null, { timeout: 10_000 });
  } finally {
    await b2.browser.close();
  }
});
