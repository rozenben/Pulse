// Contacts import parsing (core/contactsParse.ts): vCard 3/4, CSV, Contact
// Picker results, E.164 normalisation and duplicate merging.
import { test } from "node:test";
import assert from "node:assert/strict";
import { buildPreview, fromPicker, groupLetter, parseCsv, parseVcf, toE164 } from "../src/core/contactsParse.js";

test("toE164 normalises international and national numbers", () => {
  assert.equal(toE164("+1 (415) 555-0100"), "+14155550100");
  assert.equal(toE164("0044 20 7946 0958"), "+442079460958");
  assert.equal(toE164("(415) 555-0100", "US"), "+14155550100");
  assert.equal(toE164("1-415-555-0100", "US"), "+14155550100");
  assert.equal(toE164("030 1234567", "DE"), "+49301234567");
  assert.equal(toE164("tel:+49301234567"), "+49301234567");
  assert.equal(toE164("+1 415 555 0100 ext. 12"), "+14155550100");
  for (const bad of ["", "12", "555-0100", "+0123456789", "abc", "+1234567890123456"]) {
    assert.equal(toE164(bad, "US"), undefined, bad);
  }
});

test("parseVcf reads vCard 3 and 4 with folded lines and several numbers", () => {
  const vcf = [
    "BEGIN:VCARD", "VERSION:3.0", "N:Lovelace;Ada;;;", "FN:Ada Lovelace",
    "TEL;TYPE=CELL:+1 415 555 0100", "item1.TEL;TYPE=WORK:+44 20 7946 0958", "NOTE:Met at the\\, conference", "END:VCARD",
    "BEGIN:VCARD", "VERSION:4.0", "FN:Grace", " Hopper", "TEL;VALUE=uri;TYPE=cell:tel:+49-30-1234567", "END:VCARD",
    "BEGIN:VCARD", "VERSION:3.0", "N:Turing;Alan;;;", "TEL:(415) 555-0199", "END:VCARD",
  ].join("\r\n");
  const e = parseVcf(vcf);
  assert.equal(e.length, 3);
  assert.deepEqual(e[0], { name: "Ada Lovelace", phones: ["+1 415 555 0100", "+44 20 7946 0958"], username: undefined, note: "Met at the, conference" });
  assert.equal(e[1]!.name, "GraceHopper");
  assert.equal(e[2]!.name, "Alan Turing");
  const p = buildPreview(e, "US");
  assert.deepEqual(p.contacts.map((c) => c.phone_e164), ["+14155550100", "+442079460958", "+49301234567", "+14155550199"]);
  assert.equal(p.invalid.length, 0);
});

test("parseCsv handles headers, quoting and the header-less name,phone form", () => {
  const csv = 'name,phone,username,note\n"Smith, Jo",+1 415 555 0101,jo_smith,"says ""hi"""\nBob,0151 2345678,,\n';
  const e = parseCsv(csv);
  assert.equal(e.length, 2);
  assert.deepEqual(e[0], { name: "Smith, Jo", phones: ["+1 415 555 0101"], username: "jo_smith", note: 'says "hi"' });
  const p = buildPreview(e, "DE");
  assert.equal(p.contacts[1]!.phone_e164, "+491512345678");
  const bare = parseCsv("Ann,+14155550102\nBen,+14155550103");
  assert.deepEqual(bare.map((x) => x.name), ["Ann", "Ben"]);
  const google = parseCsv("First Name,Last Name,Phone 1 - Value,Phone 2 - Value\nKim,Lee,+14155550104,+14155550105\n");
  assert.equal(google[0]!.name, "Kim Lee");
  assert.equal(google[0]!.phones.length, 2);
});

test("buildPreview merges duplicates and reports invalid numbers", () => {
  const p = buildPreview(
    [
      { name: "Ann", phones: ["+14155550102", "(415) 555-0102"] },
      { name: "Ann (work)", phones: ["+1 415 555 0102"], note: "work" },
      { name: "Nope", phones: ["12"] },
      { name: "", phones: [] },
    ],
    "US",
  );
  assert.equal(p.contacts.length, 1);
  assert.deepEqual(p.contacts[0], { display_name: "Ann", phone_e164: "+14155550102", note: "work" });
  assert.equal(p.merged, 1);
  assert.equal(p.invalid.length, 2);
});

test("fromPicker and groupLetter", () => {
  const e = fromPicker([{ name: ["Zoe"], tel: ["+14155550106", "+14155550107"] }, { tel: [] }]);
  assert.equal(e.length, 2);
  assert.equal(buildPreview(e, "US").contacts.length, 2);
  assert.equal(groupLetter("zoe"), "Z");
  assert.equal(groupLetter("Émile"), "#");
  assert.equal(groupLetter("42"), "#");
});
