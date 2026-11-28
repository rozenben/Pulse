// CT1: Contacts tab — add, save from a chat, import .vcf/.csv, open a chat; phone + desktop.
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, writeFileSync, mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { startStack, stopStack, newPrimary, newBrowser, enroll, startChat } from "./harness.mjs";

const SHOTS = join(dirname(fileURLToPath(import.meta.url)), "screenshots");
mkdirSync(SHOTS, { recursive: true });
const TMP = mkdtempSync(join(tmpdir(), "pulse-ct1-"));
let b, page, primary, peer, onPulse;

before(async () => {
  await startStack();
  primary = await newPrimary();
  peer = await newPrimary();
  onPulse = await newPrimary();
  b = await newBrowser();
  page = b.page;
  await page.setViewportSize({ width: 390, height: 844 });
  await enroll(page, primary);
  await page.locator('[data-testid="app-shell"][data-route="chats"]').waitFor({ timeout: 30_000 });
});
after(async () => {
  await b?.browser.close();
  await stopStack();
});
async function shot(name) {
  await page.waitForTimeout(250);
  await page.screenshot({ path: join(SHOTS, `${name}.png`) });
}
const row = (t) => page.getByTestId("contact-row").filter({ hasText: t });

test("phone: empty state, then add a contact", async () => {
  await page.getByTestId("nav-contacts").click();
  assert.equal((await page.getByTestId("nav-contacts").textContent()).trim(), "Contacts");
  await shot("ct1-phone-contacts-empty");
  assert.doesNotMatch(await page.locator("body").innerText(), /friend/i);
  await page.getByTestId("add-contact").first().click();
  await page.getByTestId("contact-name").fill("Alice Added");
  await page.getByTestId("contact-phone").fill("+1 202 555 0143");
  await page.getByTestId("contact-save").click();
  await row("Alice Added").waitFor({ timeout: 15_000 });
});

test("phone: save a contact from a chat header", async () => {
  await startChat(page, peer.phone);
  await page.getByTestId("save-contact").click();
  const name = page.getByTestId("contact-editor").getByTestId("contact-name");
  if (await name.isVisible({ timeout: 2000 }).catch(() => false)) {
    await name.fill("Chat Peer");
    await page.getByTestId("contact-save").click();
  }
  await page.getByTestId("contact-saved").waitFor({ timeout: 15_000 });
  await shot("ct1-phone-chat-saved");
});

test("phone: import a .vcf (3 cards, one on Pulse) and a .csv", async () => {
  const vcf = [
    ["Vera Pulse", onPulse.phone],
    ["Victor Nobody", "+12025550101"],
    ["Wanda Two", "+12025550177"],
  ].map(([n, t]) => `BEGIN:VCARD\r\nVERSION:3.0\r\nFN:${n}\r\nTEL;TYPE=CELL:${t}\r\nEND:VCARD\r\n`).join("");
  const vf = join(TMP, "c.vcf");
  writeFileSync(vf, vcf);
  await page.getByTestId("nav-contacts").click();
  await page.getByTestId("import-contacts").first().click();
  await page.getByTestId("import-file").setInputFiles(vf);
  await page.getByTestId("import-preview").waitFor();
  assert.equal(await page.getByTestId("import-row").count(), 3);
  await shot("ct1-phone-import-preview");
  await page.getByTestId("import-confirm").click();
  await page.getByTestId("import-result").waitFor({ timeout: 20_000 });
  assert.match(await page.getByTestId("import-on-pulse").textContent(), /^\s*1\b/);
  await shot("ct1-phone-import-result");
  await page.getByTestId("import-done").click();
  await row("Vera Pulse").getByTestId("on-pulse").waitFor();

  const cf = join(TMP, "c.csv");
  writeFileSync(cf, "name,phone\nCarl Csv,+12025550188\nCora Csv,(202) 555-0199\n");
  await page.getByTestId("import-contacts").first().click();
  await page.getByTestId("import-file").setInputFiles(cf);
  await page.getByTestId("import-preview").waitFor();
  await page.getByTestId("import-confirm").click();
  await page.getByTestId("import-result").waitFor({ timeout: 20_000 });
  await page.getByTestId("import-done").click();
  await row("Cora Csv").waitFor();
  await shot("ct1-phone-contacts-list");
});

test("desktop: start a chat from Contacts", async () => {
  await page.setViewportSize({ width: 1280, height: 800 });
  await page.getByTestId("nav-contacts").click();
  await page.getByTestId("contact-search").fill("Vera");
  await row("Vera Pulse").waitFor();
  await shot("ct1-desktop-contacts");
  await row("Vera Pulse").getByTestId("contact-open").click();
  await page.getByTestId("chat").waitFor({ timeout: 15_000 });
  await shot("ct1-desktop-chat-from-contact");
});
