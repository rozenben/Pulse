// UI2: chats by phone number / @username, verified exchange with a simulator
// peer, private Contacts (add by @username),
// settings, at phone (390x844) and desktop widths, with screenshots.
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { startStack, stopStack, newPrimary, newBrowser, enroll, pageApi, startChat } from "./harness.mjs";

const SHOTS = join(dirname(fileURLToPath(import.meta.url)), "screenshots");
mkdirSync(SHOTS, { recursive: true });
const PHONE = { width: 390, height: 844 };
const DESKTOP = { width: 1280, height: 800 };
let b, page, primary, peer, peer2, me, conv;

before(async () => {
  await startStack();
  primary = await newPrimary(); // the web user's own phone
  peer = await newPrimary(); // a person to chat with (simulated phone)
  peer2 = await newPrimary(); // a second person to save as a contact
  b = await newBrowser();
  page = b.page;
  await page.setViewportSize(PHONE);
  await enroll(page, primary);
  await page.locator('[data-testid="app-shell"][data-route="chats"]').waitFor({ timeout: 30_000 });
  me = (await page.evaluate(() => window.pulseDev.loadState())).userId;
});

after(async () => {
  await b?.browser.close();
  await stopStack();
});

async function noHorizontalScroll(label) {
  const [sw, cw] = await page.evaluate(() => [document.documentElement.scrollWidth, document.documentElement.clientWidth]);
  assert.ok(sw <= cw, `${label}: horizontal scroll (${sw} > ${cw})`);
}
async function shot(name) {
  await page.waitForTimeout(250);
  await noHorizontalScroll(name);
  await page.screenshot({ path: join(SHOTS, `${name}.png`), fullPage: false });
}
const bubble = (text) => page.getByTestId("msg").filter({ hasText: text });
const peerClient = (...args) => peer.cli("client", "--", ...args);

test("lookup: exact phone and @username only; unknown and partial find nothing", async () => {
  const hit = await pageApi(page, "GET", `/v1/users/lookup?handle=${encodeURIComponent(peer.phone)}`);
  assert.ok(hit.ok, JSON.stringify(hit));
  assert.equal(hit.body.user_id, peer.user_id);
  const byName = await pageApi(page, "GET", `/v1/users/lookup?handle=${encodeURIComponent("@" + peer.username)}`);
  assert.equal(byName.body?.user_id, peer.user_id);
  for (const h of [peer.phone.slice(0, -2), "@" + peer.username.slice(0, -1), "@nobody_at_all_zz"]) {
    const r = await pageApi(page, "GET", `/v1/users/lookup?handle=${encodeURIComponent(h)}`);
    assert.equal(r.ok, false, h);
    assert.equal(r.status, 404, h);
  }
});

test("phone: empty chats, the New chat sheet, unknown number shows an error", async () => {
  await page.getByTestId("nav-chat").click();
  await page.getByTestId("empty").waitFor();
  await shot("ui2-phone-chats-empty");
  await page.getByTestId("new-chat").click();
  await page.getByTestId("peer-id").fill("+1 555 000 0000");
  await page.getByTestId("start-chat").click();
  await page.getByTestId("new-chat-error").waitFor({ timeout: 15_000 });
  await shot("ui2-phone-new-chat-sheet");
  await page.keyboard.press("Escape");
});

test("phone: start a chat by phone number and exchange verified messages with a simulator", async () => {
  conv = await startChat(page, peer.phone.replace(/^\+1/, "+1 "));
  assert.equal((await page.getByTestId("chat-peer-name").textContent()).length > 0, true);
  await page.getByTestId("chat-request").waitFor();
  await peer.cli("accept", "--conversation", conv);
  await page.getByTestId("chat-request").waitFor({ state: "detached", timeout: 20_000 });

  await page.getByTestId("msg-draft").fill("hello by phone number");
  await page.getByTestId("msg-send").click();
  const out = bubble("hello by phone number");
  await out.waitFor({ timeout: 20_000 });
  assert.equal(await out.getAttribute("data-dir"), "out");
  assert.equal(await out.getAttribute("data-badge"), "verified");

  await peerClient("send", "--conversation", conv, "--text", "hi from the phone", "--biometric-ok");
  const inb = bubble("hi from the phone");
  await inb.waitFor({ timeout: 20_000 });
  assert.equal(await inb.getAttribute("data-badge"), "verified");
  // Icon and words, not colour alone.
  assert.equal(await inb.getByTestId("badge-glyph").getAttribute("data-glyph"), "shield");
  assert.equal(await inb.getByTestId("badge-text").textContent(), "Biometrically verified");
  // Bubbles: mine right, theirs left.
  const [ob, ib] = [await out.boundingBox(), await inb.boundingBox()];
  assert.ok(ob.x + ob.width > ib.x + ib.width, "outgoing bubble sits right");
  assert.ok(await page.getByTestId("day-sep").first().isVisible(), "grouped by day");

  // Grace from the simulator: link icon, never the shield.
  await peerClient("quick-send", "--conversation", conv, "--text", "anchor two", "--text", "quick follow-up", "--biometric-ok");
  const g = bubble("quick follow-up");
  await g.waitFor({ timeout: 20_000 });
  assert.equal(await g.getAttribute("data-badge"), "grace");
  assert.equal(await g.getByTestId("badge-glyph").getAttribute("data-glyph"), "link");
  assert.equal(await g.locator('[data-icon="shield"]').count(), 0);

  // Composer usable at 390x844: visible above the tab bar, no horizontal scroll.
  const draft = await page.getByTestId("msg-draft").boundingBox();
  const send = await page.getByTestId("msg-send").boundingBox();
  const nav = await page.getByTestId("nav-chat").boundingBox();
  assert.ok(draft.y + draft.height <= nav.y, "composer above the tab bar");
  assert.ok(send.x + send.width <= PHONE.width, "send button inside the viewport");
  assert.equal(await page.getByTestId("composer-status").getAttribute("data-mode"), "strict");
  await shot("ui2-phone-conversation");

  // The info sheet explains every state.
  await inb.getByTestId("badge-info").click();
  await page.getByTestId("badge-sheet").waitFor();
  assert.equal(await page.getByTestId("badge-legend").locator("li").count(), 3);
  await shot("ui2-phone-badge-info");
  await page.keyboard.press("Escape");
});

test("phone: chat list shows name, preview, time and unread dot", async () => {
  await page.getByTestId("nav-chat").click();
  const row = page.locator(`[data-testid="conv"][data-conversation-id="${conv}"]`);
  await row.waitFor();
  assert.match(await row.getByTestId("conv-preview").textContent(), /quick follow-up/);
  assert.doesNotMatch(await row.getByTestId("conv-name").textContent(), /^usr_/);
  await peerClient("send", "--conversation", conv, "--text", "are you there?", "--biometric-ok");
  await row.getByTestId("unread").waitFor({ timeout: 20_000 });
  await shot("ui2-phone-chats");
  await row.getByTestId("open-conv").click();
  await bubble("are you there?").waitFor({ timeout: 20_000 });
  await page.getByTestId("nav-chat").click();
  await row.waitFor();
  assert.equal(await row.getByTestId("unread").count(), 0, "opening the chat clears the unread dot");
});

test("phone: add people by @username to the private Contacts list", async () => {
  await page.getByTestId("nav-contacts").click();
  await page.getByTestId("empty").waitFor();
  for (const [i, p] of [peer, peer2].entries()) {
    await page.getByTestId("add-contact").click();
    await page.getByTestId("contact-name").fill(`Contact ${i + 1}`);
    await page.getByTestId("contact-username").fill("@" + p.username);
    await page.getByTestId("contact-save").click();
    await page.getByTestId("contact-row").filter({ hasText: `Contact ${i + 1}` }).waitFor({ timeout: 15_000 });
  }
  assert.equal(await page.locator(".tab .ic svg").count(), 3, "tab icons are SVG; three tabs");
  assert.equal(await page.getByTestId("nav-contacts").textContent(), "Contacts");
  await shot("ui2-phone-contacts");
});

test("phone: settings — profile name, devices with status chips, theme toggle", async () => {
  await page.getByTestId("nav-settings").click();
  await page.getByTestId("profile-name").waitFor();
  await page.getByTestId("profile-name").fill("Web Tester");
  await page.getByTestId("profile-save").click();
  await page.getByTestId("profile-msg").filter({ hasText: "Saved" }).waitFor({ timeout: 15_000 });
  assert.ok((await page.getByTestId("device-status").count()) >= 1);
  await page.getByTestId("theme-dark").click();
  assert.equal(await page.evaluate(() => document.documentElement.dataset.theme), "dark");
  await shot("ui2-phone-settings-dark");
  await page.getByTestId("theme-system").click();
  assert.equal(await page.evaluate(() => document.documentElement.dataset.theme ?? null), null);
  await shot("ui2-phone-settings");
});

test("desktop: screenshots of chats, conversation, contacts and settings", async () => {
  await page.setViewportSize(DESKTOP);
  await page.getByTestId("nav-chat").click();
  await page.getByTestId("conv").first().waitFor();
  await shot("ui2-desktop-chats");
  await page.locator(`[data-testid="conv"][data-conversation-id="${conv}"] [data-testid="open-conv"]`).click();
  await bubble("hi from the phone").waitFor();
  await shot("ui2-desktop-conversation");
  await page.getByTestId("nav-contacts").click();
  await page.getByTestId("contact-row").first().waitFor();
  await shot("ui2-desktop-contacts");
  await page.getByTestId("nav-settings").click();
  await page.getByTestId("profile-name").waitFor();
  await shot("ui2-desktop-settings");
});
