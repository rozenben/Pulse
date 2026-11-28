// People: exact-handle lookup and a small profile cache for names/avatars.
// The server only answers exact phone (E.164) or @username matches.
import { useEffect, useState } from "react";
import { api } from "../core/api.js";

export interface Person {
  user_id: string;
  username: string;
  display_name: string;
}

const cache = new Map<string, Promise<Person | null>>();

export function profile(userId: string): Promise<Person | null> {
  let p = cache.get(userId);
  if (!p) {
    p = api<Person>("GET", `/v1/users/${encodeURIComponent(userId)}`).catch(() => {
      cache.delete(userId);
      return null;
    });
    cache.set(userId, p);
  }
  return p;
}

export function forgetProfile(userId: string): void {
  cache.delete(userId);
}

/** Normalizes user input to the form the lookup endpoint accepts. */
export function normalizeHandle(raw: string): string {
  const s = raw.trim();
  if (/^\+?[0-9][0-9\s().-]{5,}$/.test(s)) return "+" + s.replace(/[^0-9]/g, "");
  return s.startsWith("@") ? s : "@" + s;
}

/** Resolves a phone number, @username or (legacy) usr_ id to a person. */
export async function lookup(raw: string): Promise<Person> {
  const s = raw.trim();
  if (/^usr_[A-Za-z0-9_-]+$/.test(s)) {
    const p = await profile(s);
    if (!p) throw new Error("No one found with that id.");
    return p;
  }
  const p = await api<Person>("GET", `/v1/users/lookup?handle=${encodeURIComponent(normalizeHandle(s))}`);
  cache.set(p.user_id, Promise.resolve(p));
  return p;
}

/** Display name for a user id, resolved asynchronously (falls back to a short id). */
export function usePerson(userId: string | undefined): Person | null {
  const [p, setP] = useState<Person | null>(null);
  useEffect(() => {
    let live = true;
    setP(null);
    if (userId) void profile(userId).then((x) => live && setP(x));
    return () => {
      live = false;
    };
  }, [userId]);
  return p;
}

export const nameOf = (p: Person | null, fallback = "Someone"): string => p?.display_name || (p?.username ? "@" + p.username : fallback);

/** "@username" wrapped in a left-to-right isolate (LRI…PDI) so RTL usernames keep the @ in front. */
export function atHandle(username: string): string {
  return "\u2066@" + username + "\u2069";
}
