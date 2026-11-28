// Contacts import parsing (DESIGN Revision 3 §11.6a). Files are parsed in the
// browser; the server only ever receives the parsed, normalised entries.
// Pure functions (no DOM, no network) so they are unit-tested under Node.

export interface ParsedContact {
  display_name: string;
  phone_e164?: string;
  username?: string;
  note?: string;
}

/** Calling codes offered in the import dialog's default-country picker. */
export const COUNTRIES: { iso: string; name: string; cc: string }[] = [
  { iso: "US", name: "United States / Canada (+1)", cc: "1" },
  { iso: "GB", name: "United Kingdom (+44)", cc: "44" },
  { iso: "DE", name: "Germany (+49)", cc: "49" },
  { iso: "FR", name: "France (+33)", cc: "33" },
  { iso: "ES", name: "Spain (+34)", cc: "34" },
  { iso: "IT", name: "Italy (+39)", cc: "39" },
  { iso: "NL", name: "Netherlands (+31)", cc: "31" },
  { iso: "CH", name: "Switzerland (+41)", cc: "41" },
  { iso: "SE", name: "Sweden (+46)", cc: "46" },
  { iso: "PL", name: "Poland (+48)", cc: "48" },
  { iso: "IE", name: "Ireland (+353)", cc: "353" },
  { iso: "IN", name: "India (+91)", cc: "91" },
  { iso: "BR", name: "Brazil (+55)", cc: "55" },
  { iso: "MX", name: "Mexico (+52)", cc: "52" },
  { iso: "AU", name: "Australia (+61)", cc: "61" },
  { iso: "NZ", name: "New Zealand (+64)", cc: "64" },
  { iso: "JP", name: "Japan (+81)", cc: "81" },
  { iso: "CN", name: "China (+86)", cc: "86" },
  { iso: "ZA", name: "South Africa (+27)", cc: "27" },
  { iso: "NG", name: "Nigeria (+234)", cc: "234" },
];

const E164 = /^\+[1-9][0-9]{6,14}$/;

/**
 * Normalises a phone number to E.164. Numbers with "+" or "00" are taken as
 * international; otherwise the default country's calling code is applied
 * (dropping a national trunk "0", or a leading "1" for NANP). Returns
 * undefined when the result is not a plausible E.164 number.
 */
export function toE164(raw: string, defaultCountry = "US"): string | undefined {
  let s = raw.trim().replace(/^tel:/i, "");
  s = s.replace(/(ext\.?|x|;).*$/i, ""); // drop extensions
  const intl = s.startsWith("+") || s.startsWith("00");
  let digits = s.replace(/[^0-9]/g, "");
  if (!digits) return undefined;
  let out: string;
  if (intl) {
    out = "+" + (s.startsWith("00") ? digits.slice(2) : digits);
  } else {
    const cc = COUNTRIES.find((c) => c.iso === defaultCountry)?.cc ?? "1";
    if (cc === "1") {
      if (digits.length === 11 && digits.startsWith("1")) digits = digits.slice(1);
      if (digits.length !== 10) return undefined;
    } else if (digits.startsWith("0")) {
      digits = digits.replace(/^0+/, "");
    }
    out = "+" + cc + digits;
  }
  return E164.test(out) ? out : undefined;
}

const USERNAME = /^@?[A-Za-z0-9_.]{3,32}$/;

function cleanUsername(raw: string | undefined): string | undefined {
  const s = (raw ?? "").trim();
  return USERNAME.test(s) ? s.replace(/^@/, "").toLowerCase() : undefined;
}

/** A raw entry before normalisation (several numbers per person allowed). */
export interface RawEntry {
  name: string;
  phones: string[];
  username?: string;
  note?: string;
}

// ---------- vCard 3.0 / 4.0 ----------

function unfold(text: string): string[] {
  // RFC 6350 §3.2: a line starting with space/tab continues the previous one.
  return text.replace(/\r\n|\r/g, "\n").replace(/\n[ \t]/g, "").split("\n");
}

function unescapeV(v: string): string {
  return v.replace(/\\n/gi, "\n").replace(/\\([,;\\])/g, "$1");
}

/** Parses one or more vCards; every TEL of a card is kept. */
export function parseVcf(text: string): RawEntry[] {
  const out: RawEntry[] = [];
  let cur: (RawEntry & { n?: string }) | null = null;
  for (const line of unfold(text)) {
    const idx = line.indexOf(":");
    if (idx < 0) continue;
    const head = line.slice(0, idx);
    const value = line.slice(idx + 1);
    const prop = (head.split(";")[0] ?? "").split(".").pop()!.toUpperCase(); // strip "item1." groups
    if (prop === "BEGIN" && value.trim().toUpperCase() === "VCARD") {
      cur = { name: "", phones: [] };
    } else if (prop === "END" && value.trim().toUpperCase() === "VCARD") {
      if (cur) {
        const name = cur.name || cur.n || "";
        out.push({ name, phones: cur.phones, username: cur.username, note: cur.note });
      }
      cur = null;
    } else if (cur) {
      if (prop === "FN") cur.name = unescapeV(value).trim();
      else if (prop === "N") {
        const [family = "", given = ""] = value.split(";").map(unescapeV);
        cur.n = [given.trim(), family.trim()].filter(Boolean).join(" ");
      } else if (prop === "TEL") cur.phones.push(unescapeV(value).trim());
      else if (prop === "NOTE") cur.note = unescapeV(value).trim();
      else if (prop === "NICKNAME" && !cur.username && cleanUsername(value)) cur.username = cleanUsername(value);
    }
  }
  return out;
}

// ---------- CSV (RFC 4180 quoting) ----------

function csvRows(text: string): string[][] {
  const rows: string[][] = [];
  let row: string[] = [];
  let field = "";
  let q = false;
  const t = text.replace(/^\uFEFF/, "");
  for (let i = 0; i < t.length; i++) {
    const ch = t[i]!;
    if (q) {
      if (ch === '"' && t[i + 1] === '"') (field += '"'), i++;
      else if (ch === '"') q = false;
      else field += ch;
    } else if (ch === '"') q = true;
    else if (ch === "," || ch === ";" || ch === "\t") row.push(field), (field = "");
    else if (ch === "\n" || ch === "\r") {
      if (ch === "\r" && t[i + 1] === "\n") i++;
      row.push(field), rows.push(row), (row = []), (field = "");
    } else field += ch;
  }
  if (field || row.length) row.push(field), rows.push(row);
  return rows.filter((r) => r.some((c) => c.trim()));
}

/**
 * Parses a CSV with a header row. Recognised columns: name (or "display
 * name", "full name", "first name"+"last name"), phone/tel/mobile (any
 * number of them), username, note. Without a recognisable header the first
 * two columns are taken as name, phone.
 */
export function parseCsv(text: string): RawEntry[] {
  const rows = csvRows(text);
  if (rows.length === 0) return [];
  const header = rows[0]!.map((h) => h.trim().toLowerCase());
  const find = (...names: string[]) => header.findIndex((h) => names.includes(h));
  let nameI = find("name", "display name", "display_name", "full name", "fn");
  const firstI = find("first name", "given name", "first_name");
  const lastI = find("last name", "family name", "last_name");
  const phoneIs = header.map((h, i) => (/(phone|tel|mobile|cell|number)/.test(h) ? i : -1)).filter((i) => i >= 0);
  const userI = find("username", "user", "handle");
  const noteI = find("note", "notes");
  let body = rows.slice(1);
  if (nameI < 0 && firstI < 0 && phoneIs.length === 0) {
    nameI = 0;
    phoneIs.push(1);
    body = rows;
  }
  return body.map((r) => {
    const cell = (i: number) => (i >= 0 ? (r[i] ?? "").trim() : "");
    const name = cell(nameI) || [cell(firstI), cell(lastI)].filter(Boolean).join(" ");
    return {
      name,
      phones: phoneIs.map(cell).filter(Boolean),
      username: cleanUsername(cell(userI)),
      note: cell(noteI) || undefined,
    };
  });
}

/** Contact Picker API results: [{name: string[], tel: string[]}]. */
export function fromPicker(sel: { name?: string[]; tel?: string[]; email?: string[] }[]): RawEntry[] {
  return sel.map((c) => ({ name: (c.name ?? [])[0] ?? "", phones: c.tel ?? [] }));
}

export interface Preview {
  contacts: ParsedContact[];
  invalid: { name: string; value: string }[];
  merged: number;
}

/**
 * Normalises numbers and merges duplicates: one contact per distinct E.164
 * number (a card with several numbers becomes several contacts named the
 * same; a number appearing twice keeps the first name and any note).
 */
export function buildPreview(entries: RawEntry[], defaultCountry: string): Preview {
  const byKey = new Map<string, ParsedContact>();
  const invalid: Preview["invalid"] = [];
  let merged = 0;
  const add = (key: string, c: ParsedContact) => {
    const prev = byKey.get(key);
    if (prev) {
      merged++;
      prev.note ??= c.note;
      prev.username ??= c.username;
    } else byKey.set(key, c);
  };
  for (const e of entries) {
    const name = (e.name || "").trim().slice(0, 100);
    const phones = [...new Set(e.phones.map((p) => toE164(p, defaultCountry)))];
    for (const p of e.phones) if (!toE164(p, defaultCountry)) invalid.push({ name, value: p });
    const valid = phones.filter((p): p is string => !!p);
    const note = e.note?.slice(0, 500) || undefined;
    if (valid.length === 0) {
      if (e.username) add("u:" + e.username, { display_name: name || "@" + e.username, username: e.username, note });
      else if (e.phones.length === 0) invalid.push({ name, value: "(no phone number)" });
      continue;
    }
    for (const p of valid) add("p:" + p, { display_name: name || p, phone_e164: p, note });
  }
  const contacts = [...byKey.values()].map((c) => JSON.parse(JSON.stringify(c)) as ParsedContact);
  return { contacts, invalid, merged };
}

/** First letter for A-Z grouping ("#" for anything else). */
export function groupLetter(name: string): string {
  const c = name.trim().charAt(0).toUpperCase();
  return /[A-Z]/.test(c) ? c : "#";
}
