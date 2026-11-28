// UI1: app shell navigation, Back button, default route and screenshots at
// phone (390x844) and desktop (1280x800) viewports.
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { WEB, startStack, stopStack, newPrimary, newBrowser, latestOtp, gotoFeed } from "./harness.mjs";

const SHOTS = join(dirname(fileURLToPath(import.meta.url)), "screenshots");
mkdirSync(SHOTS, { recursive: true });
const TABS = [
  ["chats", "nav-chat", "chat"],
  ["feed", "nav-feed", "screen-feed"],
  ["friends", "nav-friends", "screen-friends"],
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
  await page.getByTestId("enroll").waitFor();
  assert.ok(await page.getByTestId("start-over").isVisible(), "start over on the passkey step");
  await shot("phone-onboarding-3-passkey");
  await page.getByTestId("enroll").click();
  const qr = (await page.getByTestId("qr").textContent({ timeout: 30_000 })).trim();
  assert.ok(await page.getByTestId("start-over").isVisible(), "start over on the approval step");
  await shot("phone-onboarding-4-approve");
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

test("phone: feed with a post, a comment and the edit form", async () => {
  await page.setViewportSize({ width: 390, height: 844 });
  await gotoFeed(page);
  await page.getByTestId("post-draft").fill("Hello from the UI suite — a reasonably long post to check wrapping on small screens.");
  await page.getByTestId("post-submit").click();
  const post = page.getByTestId("post").first();
  await post.waitFor({ timeout: 30_000 });
  await post.getByTestId("comment-draft").fill("first comment");
  await post.getByTestId("comment-submit").click();
  await post.getByTestId("comment").first().waitFor({ timeout: 30_000 });
  await shot("phone-feed-post");
  await post.getByTestId("edit").click();
  await post.getByTestId("edit-text").waitFor();
  await shot("phone-feed-edit");
});

test("phone: conversation deep link opens the chat and Back returns to the list", async () => {
  await page.getByTestId("nav-chat").click();
  await page.getByTestId("peer-id").fill(peer.user_id);
  await page.getByTestId("start-chat").click();
  await page.getByTestId("conv").first().waitFor();
  const conv = await page.getByTestId("conv").first().getAttribute("data-conversation-id");
  await peer.cli("accept", "--conversation", conv);
  await page.getByTestId("nav-feed").click();
  await page.getByTestId("screen-feed").waitFor();
  await page.goto(WEB + `/#/chats/${conv}`);
  await page.getByTestId("chat").waitFor({ timeout: 20_000 });
  assert.match(page.url(), new RegExp(`#/chats/${conv}$`));
  await shot("phone-conversation");
  await page.goBack();
  await page.waitForFunction(() => location.hash === "#/feed");
  await page.getByTestId("screen-feed").waitFor();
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
  await page.goto(WEB + "/#/feed");
  await page.getByTestId("screen-feed").waitFor();
  assert.equal(await route(), "feed");
  await page.goto(WEB + "/#/");
  await page.waitForFunction(() => location.hash === "#/chats");
  assert.equal(await route(), "chats");
});

test("a cancelled biometric prompt keeps the feed draft", async () => {
  await page.getByTestId("nav-feed").click();
  await page.getByTestId("post-draft").fill("draft survives cancel");
  await b.setUV(false);
  try {
    await page.getByTestId("post-submit").click();
    await page.getByTestId("post-error").waitFor({ timeout: 20_000 });
  } finally {
    await b.setUV(true);
  }
  assert.equal(await page.getByTestId("post-draft").inputValue(), "draft survives cancel");
  await page.getByTestId("nav-chat").click();
  await page.getByTestId("nav-feed").click();
  assert.equal(await page.getByTestId("post-draft").inputValue(), "draft survives cancel");
  await page.getByTestId("post-draft").fill("");
});
