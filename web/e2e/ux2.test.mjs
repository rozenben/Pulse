// UX2: PhoneInput (country dropdown + national digits) in sign-up, Add
// contact and New chat; .vcf import with national-format numbers. Phone width.
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, writeFileSync, mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { startStack, stopStack, newPrimary, newBrowser, enroll, WEB } from "./harness.mjs";

const SHOTS = join(dirname(fileURLToPath(import.meta.url)), "screenshots");
mkdirSync(SHOTS, { recursive: true });
const TMP = mkdtempSync(join(tmpdir(), "pulse-ux2-"));
let b, page, primary, peer;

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
const shot = async (name) => (await page.waitForTimeout(200), page.screenshot({ path: join(SHOTS, `${name}.png`) }));
const field = (id) => page.getByTestId(`${id}-field`);
async function chooseCountry(id, search, iso) {
  await page.getByTestId(`${id}-country`).click();
  await page.getByTestId(`${id}-country-search`).fill(search);
  await page.getByTestId(`country-option-${iso}`).click();
  assert.equal(await page.getByTestId(`${id}-country`).getAttribute("data-country"), iso);
}

test("sign-up: country dropdown + national digits, validation, paste with +code, email link", async () => {
  await page.goto(WEB + "/");
  assert.equal(await page.getByTestId("handle-country").getAttribute("data-country"), "US", "browser locale default");
  await chooseCountry("handle", "Israel", "IL");
  assert.match(await page.getByTestId("handle-country").textContent(), /\+972/);
  await page.getByTestId("handle").fill("054-123");
  await page.getByTestId("handle").blur();
  assert.match(await page.getByTestId("handle-invalid").textContent(), /Not a valid number for Israel/);
  assert.equal(await page.getByTestId("start").isDisabled(), true);
  await page.getByTestId("handle").fill("054-123-4567");
  assert.equal(await field("handle").getAttribute("data-e164"), "+972541234567");
  assert.equal(await page.getByTestId("handle-invalid").count(), 0);
  await page.getByTestId("handle").blur();
  assert.equal(await page.getByTestId("handle").inputValue(), "541234567", "trunk 0 and formatting stripped");
  await shot("ux2-phone-signup");
  // A pasted international number switches the dropdown.
  await page.getByTestId("handle").fill("+44 (0)7911 123-456".replace("(0)", ""));
  assert.equal(await page.getByTestId("handle-country").getAttribute("data-country"), "GB");
  assert.equal(await field("handle").getAttribute("data-e164"), "+447911123456");
  // Email stays available behind a small link.
  await page.getByTestId("use-email").click();
  await page.getByTestId("handle-email").waitFor();
  await page.getByTestId("use-email").click();
  await enroll(page, primary);
  await page.locator('[data-testid="app-shell"][data-route="chats"]').waitFor({ timeout: 30_000 });
});

test("add contact: country from the dropdown, national number with trunk 0", async () => {
  await page.getByTestId("nav-contacts").click();
  await page.getByTestId("add-contact").first().click();
  await page.getByTestId("contact-name").fill("Dieter Deutsch");
  await chooseCountry("contact-phone", "germ", "DE");
  await page.getByTestId("contact-phone").fill("0151");
  await page.getByTestId("contact-phone").blur();
  await page.getByTestId("contact-phone-invalid").waitFor();
  await page.getByTestId("contact-phone").fill("0151 23456789");
  assert.equal(await field("contact-phone").getAttribute("data-e164"), "+4915123456789");
  await shot("ux2-phone-add-contact");
  await page.getByTestId("contact-save").click();
  await page.getByTestId("contact-row").filter({ hasText: "Dieter Deutsch" }).filter({ hasText: "+4915123456789" }).waitFor({ timeout: 15_000 });
});

test("new chat: phone mode with dropdown, @username toggle, start by pasted number", async () => {
  await page.getByTestId("nav-chat").click();
  await page.getByTestId("new-chat").click();
  await page.getByTestId("peer-id-country").waitFor();
  await page.getByTestId("peer-id").fill("12");
  await page.getByTestId("peer-id").blur();
  await page.getByTestId("peer-id-invalid").waitFor();
  assert.equal(await page.getByTestId("start-chat").isDisabled(), true);
  await page.getByTestId("new-chat-mode-username").click();
  await page.getByTestId("peer-id-username").waitFor();
  await page.getByTestId("new-chat-mode-phone").click();
  await page.getByTestId("peer-id").fill(peer.phone);
  assert.equal(await field("peer-id").getAttribute("data-e164"), peer.phone);
  await shot("ux2-phone-new-chat");
  await page.getByTestId("start-chat").click();
  await page.getByTestId("chat").waitFor({ timeout: 20_000 });
});

test("import a .vcf with national-format numbers using the chosen country; invalid shown, fixed inline", async () => {
  const cards = [
    ["Noa Local", "054-123-4567"],
    ["Noa Again", "+972 54 123 4567"],
    ["Uri Abroad", "00 44 7911 123456"],
    ["Fifi France", "+33 6 12 34 56 78"],
    ["Broken Number", "054-12"],
  ];
  const vf = join(TMP, "il.vcf");
  writeFileSync(vf, cards.map(([n, t]) => `BEGIN:VCARD\r\nVERSION:3.0\r\nFN:${n}\r\nTEL;TYPE=CELL:${t}\r\nEND:VCARD\r\n`).join(""));
  await page.getByTestId("nav-contacts").click();
  await page.getByTestId("import-contacts").first().click();
  await page.getByTestId("import-country").selectOption("IL");
  await page.getByTestId("import-file").setInputFiles(vf);
  await page.getByTestId("import-preview").waitFor();
  const phones = async () => (await page.getByTestId("import-row-phone").allTextContents()).map((s) => s.trim());
  assert.deepEqual(await phones(), ["+972541234567", "+447911123456", "+33612345678"]);
  assert.equal(await page.getByTestId("import-invalid-row").count(), 1);
  assert.match(await page.getByTestId("import-invalid-row").textContent(), /Broken Number/);
  await shot("ux2-phone-import-preview");
  await page.getByTestId("import-fix").fill("052-765-4321");
  await page.getByTestId("import-invalid-row").waitFor({ state: "detached" });
  assert.deepEqual((await phones()).sort(), ["+33612345678", "+447911123456", "+972527654321", "+972541234567"]);
  await page.getByTestId("import-confirm").click();
  await page.getByTestId("import-result").waitFor({ timeout: 20_000 });
  await page.getByTestId("import-done").click();
  await page.getByTestId("contact-row").filter({ hasText: "Broken Number" }).waitFor();
});
