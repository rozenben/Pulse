// UI1: app shell navigation, Back button, default route and screenshots at
// phone (390x844) and desktop (1280x800) viewports.
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { WEB, startStack, stopStack, newPrimary, newBrowser, latestOtp, startChat, fillName } from "./harness.mjs";

const SHOTS = join(dirname(fileURLToPath(import.meta.url)), "screenshots");
mkdirSync(SHOTS, { recursive: true });
const TABS = [
  ["chats", "nav-chat", "chat"],
  ["contacts", "nav-contacts", "screen-contacts"],
  ["settings", "nav-settings", "settings"],
];
let b, page, primary, peer;
const themeBg = {};

before(async () => {
  await startStack();
  primary = await newPrimary();
  peer = await newPrimary();
  b = await newBrowser();
  page = b.page;
  await page.setViewportSize({ width: 390, height: 844 });
});

after(async () => {
  await b?.browser.close();
  await stopStack();
});

const route = () => page.getByTestId("app-shell").getAttribute("data-route");

async function noHorizontalScroll(label) {
  const [sw, cw] = await page.evaluate(() => [document.documentElement.scrollWidth, document.documentElement.clientWidth]);
  assert.ok(sw <= cw, `${label}: horizontal scroll (${sw} > ${cw})`);
}

/** No horizontal scroll, then full-page screenshots in light and dark themes. */
async function shot(name) {
  await page.waitForTimeout(250);
  for (const scheme of ["light", "dark"]) {
    await page.emulateMedia({ colorScheme: scheme });
    await page.waitForTimeout(100);
    await noHorizontalScroll(`${name} (${scheme})`);
    themeBg[scheme] = await page.evaluate(() => getComputedStyle(document.body).backgroundColor);
    await page.screenshot({ path: join(SHOTS, `${name}${scheme === "dark" ? "-dark" : ""}.png`), fullPage: true });
  }
  await page.emulateMedia({ colorScheme: "light" });
  assert.notEqual(themeBg.light, themeBg.dark, `${name}: dark theme applies`);
}

async function screenOf(name) {
  if (name === "chats") return page.getByTestId("conversations").waitFor({ state: "attached" });
  return page.getByTestId(TABS.find((t) => t[0] === name)[2]).first().waitFor();
}

test("onboarding: start over from the code step returns to the phone-number step", async () => {
  await page.goto(WEB + "/");
  await page.getByTestId("screen-onboarding").waitFor();
  await shot("phone-onboarding-1-handle");
  await page.getByTestId("handle").fill(primary.phone);
  await page.getByTestId("start").click();
  await page.getByTestId("otp").waitFor();
  await shot("phone-onboarding-2-otp");
  await page.getByTestId("start-over").click();
  await page.getByTestId("handle").waitFor({ timeout: 15_000 });
  assert.equal(await page.getByTestId("otp").count(), 0);
  // Survives a reload: the step is no longer resumed from storage.
  await page.reload();
  await page.getByTestId("handle").waitFor();
});

test("onboarding: guided flow to sign-in, with screenshots of every step", async () => {
  await page.getByTestId("handle").fill(primary.phone);
  await page.getByTestId("start").click();
  await page.getByTestId("otp").waitFor();
  await page.getByTestId("otp").fill(await latestOtp(primary.phone));
  await page.getByTestId("verify-otp").click();
  await page.getByTestId("display-name").waitFor();
  await shot("phone-onboarding-3-name");
  await fillName(page);
  await page.getByTestId("enroll").waitFor();
  assert.ok(await page.getByTestId("start-over").isVisible(), "start over on the passkey step");
  await shot("phone-onboarding-4-passkey");
  await page.getByTestId("enroll").click();
  const qr = (await page.getByTestId("qr").textContent({ timeout: 30_000 })).trim();
  assert.ok(await page.getByTestId("start-over").isVisible(), "start over on the approval step");
  await shot("phone-onboarding-5-approve");
  await primary.cli("approve", "--qr", qr);
  await page.locator('[data-testid="app-shell"][data-route="chats"]').waitFor({ timeout: 30_000 });
});

test("dev outbox renders at phone width", async () => {
  await page.goto(WEB + "/#/outbox");
  await page.getByTestId("outbox-row").first().waitFor();
  await shot("phone-outbox");
  await page.goBack();
  await page.locator('[data-testid="app-shell"][data-route="chats"]').waitFor();
});

test("after sign-in the app lands on Chats", async () => {
  assert.equal(await route(), "chats");
  assert.match(page.url(), /#\/chats$/);
});

for (const [label, vp] of [["phone", { width: 390, height: 844 }], ["desktop", { width: 1280, height: 800 }]]) {
  test(`${label}: every tab reaches every other tab, and Back works`, async () => {
    await page.setViewportSize(vp);
    for (const [from, fromNav] of TABS) {
      await page.getByTestId(fromNav).click();
      await screenOf(from);
      for (const [to, toNav] of TABS) {
        if (to === from) continue;
        await page.getByTestId(toNav).click();
        await screenOf(to);
        assert.equal(await route(), to, `${from} -> ${to}`);
        assert.equal(await page.getByTestId(toNav).getAttribute("aria-current"), "page");
        await noHorizontalScroll(`${label} ${to}`);
        await page.goBack();
        await screenOf(from);
        assert.equal(await route(), from, `Back from ${to} returns to ${from}`);
      }
    }
  });

  test(`${label}: nav is visible and screenshots of each screen`, async () => {
    await page.setViewportSize(vp);
    for (const [name, nav] of TABS) {
      assert.ok(await page.getByTestId(nav).isVisible(), `${nav} visible`);
      await page.getByTestId(nav).click();
      await screenOf(name);
      await shot(`${label}-${name}`);
    }
  });
}

test("phone: conversation deep link opens the chat and Back returns to the list", async () => {
  const conv = await startChat(page, peer.phone);
  await peer.cli("accept", "--conversation", conv);
  await page.getByTestId("nav-contacts").click();
  await page.getByTestId("screen-contacts").waitFor();
  await page.goto(WEB + `/#/chats/${conv}`);
  await page.getByTestId("chat").waitFor({ timeout: 20_000 });
  assert.match(page.url(), new RegExp(`#/chats/${conv}$`));
  await shot("phone-conversation");
  await page.goBack();
  await page.waitForFunction(() => location.hash === "#/contacts");
  await page.getByTestId("screen-contacts").waitFor();
  // Open from the list, then Back returns to the list.
  await page.getByTestId("nav-chat").click();
  await page.locator(`[data-testid="conv"][data-conversation-id="${conv}"] [data-testid="open-conv"]`).click();
  await page.getByTestId("chat").waitFor();
  assert.match(page.url(), new RegExp(`#/chats/${conv}$`));
  await page.goBack();
  await page.waitForFunction(() => location.hash === "#/chats");
  await page.getByTestId("conversations").waitFor();
  assert.equal(await route(), "chats");
});

test("deep links and the legacy route resolve", async () => {
  await page.goto(WEB + "/#/contacts");
  await page.getByTestId("screen-contacts").waitFor();
  assert.equal(await route(), "contacts");
  // The pre-Revision-3 Friends link lands on Contacts.
  await page.goto(WEB + "/#/friends");
  await page.getByTestId("screen-contacts").waitFor();
  assert.equal(await route(), "contacts");
  // The removed Feed route is not a screen any more.
  await page.goto(WEB + "/#/feed");
  await page.getByText("Page not found").waitFor();
  await page.goto(WEB + "/#/");
  await page.waitForFunction(() => location.hash === "#/chats");
  assert.equal(await route(), "chats");
});

