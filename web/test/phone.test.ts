// UX2: phone number normalisation (core/phone.ts, libphonenumber-js).
import { test } from "node:test";
import assert from "node:assert/strict";
import { COUNTRIES, cleanPhone, defaultCountry, isTestNumber, normalizePhone, splitE164, toE164 } from "../src/core/phone.js";
import { buildPreview, parseVcf } from "../src/core/contactsParse.js";

test("national numbers with a trunk 0 use the chosen country", () => {
  assert.equal(toE164("054-1234567", "IL"), "+972541234567");
  assert.equal(toE164("07700 900123", "GB"), "+447700900123");
  assert.equal(toE164("07911 123456", "GB"), "+447911123456");
  assert.equal(toE164("(202) 555-0143", "US"), "+12025550143");
  assert.equal(toE164("1 202 555 0143", "US"), "+12025550143");
  assert.equal(toE164("0151 23456789", "DE"), "+4915123456789");
  assert.equal(toE164("06 12 34 56 78", "FR"), "+33612345678");
  assert.equal(toE164("098765 43210", "IN"), "+919876543210");
  assert.equal(toE164("98765.43210", "IN"), "+919876543210");
});

test("00 and 011 international prefixes, and + numbers from other countries", () => {
  assert.equal(toE164("00972 54 123 4567", "GB"), "+972541234567");
  assert.equal(toE164("0044 20 7946 0958", "US"), "+442079460958");
  assert.equal(toE164("011 44 20 7946 0958", "US"), "+442079460958");
  assert.equal(toE164("+33 6 12 34 56 78", "IL"), "+33612345678");
  assert.equal(toE164("+49 (30) 1234-567", "IN"), "+49301234567");
  assert.equal(toE164("tel:+91-98765-43210", "US"), "+919876543210");
  assert.equal(toE164("+1 202 555 0143 ext. 4", "DE"), "+12025550143");
});

test("invalid numbers are rejected and reported", () => {
  for (const [bad, c] of [["", "US"], ["12", "US"], ["555-0100", "US"], ["abc", "US"], ["+0123456789", "US"],
    ["054-12345", "IL"], ["0123", "GB"], ["+1234567890123456", "US"], ["+44 1 2", "GB"]] as const) {
    assert.equal(toE164(bad, c), undefined, `${bad} ${c}`);
  }
  const n = normalizePhone("02 1234", "FR");
  assert.equal(n.valid, false);
});

test("dev test ranges are accepted; helpers", () => {
  assert.ok(isTestNumber("+15550001234"));
  assert.equal(toE164("+1 555 000 1234"), "+15550001234");
  assert.equal(cleanPhone(" (054) 123-4567 "), "0541234567");
  assert.deepEqual(splitE164("+972541234567"), { country: "IL", national: "541234567" });
  assert.equal(defaultCountry("+447911123456", ["en-US"]), "GB");
  assert.equal(defaultCountry(undefined, ["he-IL"]), "IL");
  assert.equal(defaultCountry(undefined, ["en"]), "US");
  const gb = COUNTRIES.find((c) => c.iso === "GB")!;
  assert.equal(gb.dial, "44");
  assert.equal(gb.flag, "🇬🇧");
  assert.ok(COUNTRIES.length > 200);
});

test("vCard with national-format numbers imports with the chosen country, merges and flags invalid", () => {
  const vcf = [
    "BEGIN:VCARD", "VERSION:3.0", "FN:Dana", "TEL;TYPE=CELL:054-123-4567", "END:VCARD",
    "BEGIN:VCARD", "VERSION:3.0", "FN:Dana mobile", "TEL:+972 54 123 4567", "END:VCARD",
    "BEGIN:VCARD", "VERSION:3.0", "FN:Abroad", "TEL:00 44 7911 123456", "END:VCARD",
    "BEGIN:VCARD", "VERSION:3.0", "FN:Broken", "TEL:054-12", "END:VCARD",
  ].join("\r\n");
  const p = buildPreview(parseVcf(vcf), "IL");
  assert.deepEqual(p.contacts.map((c) => c.phone_e164), ["+972541234567", "+447911123456"]);
  assert.equal(p.merged, 1);
  assert.deepEqual(p.invalid, [{ name: "Broken", value: "054-12" }]);
});
