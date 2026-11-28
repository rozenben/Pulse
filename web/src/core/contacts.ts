// Contacts API client (DESIGN Revision 3 §11.6a). Session-only: address-book
// edits never need a biometric prompt. The list is private to this account.
import { api } from "./api.js";
import type { ParsedContact } from "./contactsParse.js";

export interface Contact {
  contact_id: string;
  display_name: string;
  phone_e164: string | null;
  username: string | null;
  note: string | null;
  source: string;
  version: number;
  linked_user_id: string | null;
  on_pulse: boolean;
  blocked: boolean;
}

export const contactEvents = new EventTarget();
const changed = () => contactEvents.dispatchEvent(new Event("change"));

let cached: Contact[] | undefined;

export function cachedContacts(): Contact[] | undefined {
  return cached;
}

export async function listContacts(): Promise<Contact[]> {
  const out: Contact[] = [];
  let cursor: string | null = null;
  do {
    const r: { contacts: Contact[]; next_cursor: string | null } = await api(
      "GET",
      "/v1/contacts" + (cursor ? `?cursor=${encodeURIComponent(cursor)}` : ""),
    );
    out.push(...r.contacts);
    cursor = r.next_cursor;
  } while (cursor);
  cached = out;
  return out;
}

export interface ContactFields {
  display_name: string;
  phone_e164?: string | null;
  username?: string | null;
  note?: string | null;
}

export async function addContact(f: ContactFields): Promise<Contact> {
  const c = await api<Contact>("POST", "/v1/contacts", f);
  // Look the new number up right away so "On Pulse" shows without a reload.
  if (c.phone_e164) await discover([c.phone_e164]).catch(() => undefined);
  changed();
  return c;
}

export async function editContact(c: Contact, f: ContactFields): Promise<Contact> {
  const r = await api<Contact>("PATCH", `/v1/contacts/${encodeURIComponent(c.contact_id)}`, { version: c.version, ...f });
  if (r.phone_e164 && r.phone_e164 !== c.phone_e164) await discover([r.phone_e164]).catch(() => undefined);
  changed();
  return r;
}

export async function deleteContact(c: Contact): Promise<void> {
  await api("DELETE", `/v1/contacts/${encodeURIComponent(c.contact_id)}`);
  changed();
}

export async function saveFromConversation(conversationId: string, displayName?: string): Promise<Contact> {
  const c = await api<Contact>("POST", "/v1/contacts/from-conversation", {
    conversation_id: conversationId,
    ...(displayName ? { display_name: displayName } : {}),
  });
  changed();
  return c;
}

export interface Match {
  phone_e164: string;
  user_id: string;
  username: string;
  display_name: string;
}

/** Exact-match discovery, at most 100 numbers per request (server-capped). */
export async function discover(phones: string[]): Promise<Match[]> {
  const out: Match[] = [];
  for (let i = 0; i < phones.length; i += 100) {
    const r = await api<{ matches: Match[] }>("POST", "/v1/contacts/discover", { phones_e164: phones.slice(i, i + 100) });
    out.push(...r.matches);
  }
  return out;
}

export interface ImportResult {
  created: number;
  updated: number;
  skipped: number;
  onPulse: number;
  discoveryError?: string;
}

/** Imports parsed contacts (≤ 500 per request), then runs discovery. */
export async function importContacts(source: "PICKER" | "VCF" | "CSV", list: ParsedContact[]): Promise<ImportResult> {
  const res: ImportResult = { created: 0, updated: 0, skipped: 0, onPulse: 0 };
  for (let i = 0; i < list.length; i += 500) {
    const r = await api<{ created: number; updated: number; skipped: unknown[] }>("POST", "/v1/contacts/import", {
      source,
      entries: list.slice(i, i + 500),
    });
    res.created += r.created;
    res.updated += r.updated;
    res.skipped += r.skipped.length;
  }
  const phones = [...new Set(list.map((c) => c.phone_e164).filter((p): p is string => !!p))];
  try {
    res.onPulse = (await discover(phones)).length;
  } catch (e) {
    res.discoveryError = (e as { code?: string })?.code ?? String(e);
  }
  changed();
  return res;
}

/** Saved contacts matching a query (name, number or @username). */
export function matchContacts(list: Contact[], q: string): Contact[] {
  const s = q.trim().toLowerCase().replace(/^@/, "");
  if (!s) return [];
  const digits = s.replace(/[^0-9]/g, "");
  return list.filter(
    (c) =>
      c.display_name.toLowerCase().includes(s) ||
      (c.username ?? "").includes(s) ||
      (digits.length >= 3 && (c.phone_e164 ?? "").replace(/[^0-9]/g, "").includes(digits)),
  );
}
