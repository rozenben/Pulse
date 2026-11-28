// Phone number handling for the web client (UX2): one place that turns what
// people type, paste or import into E.164, using libphonenumber-js metadata.
// Pure functions (no DOM, no network) so they are unit-tested under Node.
import {
  type CountryCode,
  getCountries,
  getCountryCallingCode,
  isValidPhoneNumber,
  parsePhoneNumberFromString,
} from "libphonenumber-js";

// Main country for calling codes shared by several regions (so +44 7911…
// shows the UK, not Guernsey, when the number is valid in both).
const MAIN: Record<string, CountryCode> = { "1": "US", "7": "RU", "39": "IT", "44": "GB", "47": "NO", "61": "AU", "212": "MA", "262": "RE", "290": "SH", "358": "FI", "590": "GP", "599": "CW" };

export interface Country {
  iso: CountryCode;
  name: string;
  dial: string; // calling code digits, e.g. "44"
  flag: string;
}

function flagOf(iso: string): string {
  return String.fromCodePoint(...[...iso.toUpperCase()].map((c) => 0x1f1e6 + c.charCodeAt(0) - 65));
}

let names: Intl.DisplayNames | undefined;
function countryName(iso: string): string {
  try {
    names ??= new Intl.DisplayNames(["en"], { type: "region" });
    return names.of(iso) ?? iso;
  } catch {
    return iso;
  }
}

/** Every country libphonenumber knows, sorted by name. */
export const COUNTRIES: Country[] = getCountries()
  .map((iso) => ({ iso, name: countryName(iso), dial: String(getCountryCallingCode(iso)), flag: flagOf(iso) }))
  .sort((a, b) => a.name.localeCompare(b.name));

export function isCountry(iso: string | undefined): iso is CountryCode {
  return !!iso && COUNTRIES.some((c) => c.iso === iso);
}

export function countryByIso(iso: string): Country | undefined {
  return COUNTRIES.find((c) => c.iso === iso);
}

/**
 * Development/test ranges that libphonenumber rightly calls invalid but that
 * the dev simulator and review docs use (+1 555 xxx xxxx; Ofcom's drama range
 * +44 7700 900xxx). Accepted so test accounts can be reached; documented in
 * docs/DEVIATIONS.md.
 */
export function isTestNumber(e164: string): boolean {
  return /^\+1555\d{7}$/.test(e164) || /^\+447700900\d{3}$/.test(e164);
}

export interface Normalised {
  /** E.164 when the input parsed to a complete number (valid or not). */
  e164?: string;
  /** Country the number belongs to, if known. */
  country?: CountryCode;
  valid: boolean;
}

/** Strips "tel:", extensions and formatting; turns a leading 00 into "+". */
export function cleanPhone(raw: string): string {
  let s = (raw ?? "").trim().replace(/^tel:/i, "");
  s = s.replace(/(ext\.?|x|;|#).*$/i, "");
  s = s.replace(/[\s\u00a0().\-\/\u2010-\u2015]/g, "");
  if (s.startsWith("00")) s = "+" + s.slice(2);
  return s;
}

/**
 * Parses a number as typed or imported. Numbers with "+", "00" (or the
 * country's own international prefix such as 011) are international;
 * otherwise `country` applies, including its national trunk prefix
 * (IL 054-1234567 -> +972541234567, UK 07700 900123 -> +447700900123).
 */
export function normalizePhone(raw: string, country: string = "US"): Normalised {
  const s = cleanPhone(raw);
  if (!/^\+?[0-9]+$/.test(s)) return { valid: false };
  const dc = isCountry(country) ? country : "US";
  const p = parsePhoneNumberFromString(s, dc);
  if (!p || !/^\+[1-9][0-9]{6,14}$/.test(p.number)) return { valid: false };
  const e164 = p.number as string;
  return { e164, country: p.country, valid: p.isValid() || isTestNumber(e164) };
}

/** E.164 for a valid number, else undefined. */
export function toE164(raw: string, country = "US"): string | undefined {
  const n = normalizePhone(raw, country);
  return n.valid ? n.e164 : undefined;
}

/** Splits an E.164 number into its country and national digits. */
export function splitE164(e164: string | undefined): { country?: CountryCode; national: string } {
  if (!e164) return { national: "" };
  const p = parsePhoneNumberFromString(e164);
  if (!p) return { national: "" };
  let country = p.country;
  const main = MAIN[String(p.countryCallingCode)];
  if (main && country !== main && (!country || isValidPhoneNumber(String(p.nationalNumber), main))) country = main;
  if (!country) country = COUNTRIES.find((c) => c.dial === String(p.countryCallingCode))?.iso;
  return { country, national: String(p.nationalNumber) };
}

/** Default country: the user's own number, else the browser locale, else US. */
export function defaultCountry(ownPhone?: string, locales: readonly string[] = []): CountryCode {
  const own = splitE164(ownPhone).country;
  if (own) return own;
  for (const l of locales) {
    const region = l.split(/[-_]/).slice(1).find((x) => /^[A-Za-z]{2}$/.test(x))?.toUpperCase();
    if (isCountry(region)) return region;
  }
  return "US";
}
