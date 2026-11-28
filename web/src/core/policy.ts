// This browser's own copy of the user's incoming grace policy (§5.6.2).
//
// Grace items are checked against this copy, never against the server's
// claim (INV-27). Two kinds of record exist and they are never mixed:
//
//  - `policy:<scope>` — values this browser *signed* (GRACE_POLICY_SET), for
//    one chat or for "default". Only `storeSignedPolicy` writes them. A
//    per-chat signature overrides the default, as on the server.
//  - `policysync:<conversation>` — values the server reported for a chat.
//    They are an overlay that can only tighten: the effective policy is the
//    stricter of the signed policy and the overlay in each dimension. An
//    overlay is never a base and never overrides a signature.
//
// A loosening therefore takes effect only when this browser signs it.
//
// The logic is written against a small key-value interface so it runs on
// IndexedDB in the browser and on a Map in unit tests.

export interface LocalPolicy {
  x: number;
  y: number;
  policy_version: number;
  /** Signed records: "default" or the conversation id. */
  scope?: string;
  /** Overlays: the conversation and the server record the values came from. */
  conversation_id?: string;
  from?: "chat" | "default";
  /** Legacy marker of a server-synced value stored under `policy:<conv>`. */
  synced?: boolean;
}

export interface PolicyStore {
  get<T>(key: string): Promise<T | undefined>;
  /** All values whose key starts with `prefix`. */
  list<T>(prefix: string): Promise<T[]>;
  /** Atomic deletes then puts. */
  apply(puts: [string, unknown][], dels: string[]): Promise<void>;
}

export const BUILTIN_POLICY: LocalPolicy = { x: 60, y: 5, policy_version: 0 };
export const SIGNED = "policy:";
export const SYNCED = "policysync:";

/** Off is (0, 0); otherwise x in 15..120 s and y in 1..10 messages. */
export const validPolicy = (x: number, y: number): boolean =>
  Number.isInteger(x) && Number.isInteger(y) && ((x === 0 && y === 0) || (x >= 15 && x <= 120 && y >= 1 && y <= 10));

/** The stricter of two policies in each dimension; Off wins. */
export function stricter(a: { x: number; y: number }, b: { x: number; y: number }): { x: number; y: number } {
  if (a.x === 0 || a.y === 0 || b.x === 0 || b.y === 0) return { x: 0, y: 0 };
  return { x: Math.min(a.x, b.x), y: Math.min(a.y, b.y) };
}

/** The policy this browser signed that governs a chat (per-chat, else default, else built-in). */
export async function signedPolicy(db: PolicyStore, conversationId: string): Promise<LocalPolicy> {
  const own = await db.get<LocalPolicy>(SIGNED + conversationId);
  if (own && !own.synced) return own;
  return (await db.get<LocalPolicy>(SIGNED + "default")) ?? BUILTIN_POLICY;
}

/** The server-reported overlay for a chat, if any (tighten-only). */
async function syncedOverlay(db: PolicyStore, conversationId: string): Promise<LocalPolicy | undefined> {
  const o = await db.get<LocalPolicy>(SYNCED + conversationId);
  if (o) return o;
  // Records written by earlier builds: provenance unknown, so kept as a
  // per-chat overlay (the stricter reading) and never used as a base.
  const legacy = await db.get<LocalPolicy>(SIGNED + conversationId);
  return legacy?.synced ? legacy : undefined;
}

/** Effective local policy for a chat: the signed policy, tightened by any overlay. */
export async function localPolicy(db: PolicyStore, conversationId: string): Promise<LocalPolicy> {
  const base = await signedPolicy(db, conversationId);
  const o = await syncedOverlay(db, conversationId);
  if (!o) return base;
  return { ...stricter(base, o), policy_version: Math.max(base.policy_version, o.policy_version), scope: base.scope };
}

/**
 * Record the server-reported own policy for a chat as an overlay, but only
 * where it is tighter than the effective local policy and not older than
 * this browser's own signature in scope (a stale read must not undo a signed
 * change). Looser or equal reports change nothing. Returns true if stored.
 */
export async function syncPolicy(db: PolicyStore, conversationId: string, own: unknown): Promise<boolean> {
  if (!own || typeof own !== "object") return false;
  const r = own as Record<string, unknown>;
  const x = Number(r.x), y = Number(r.y), v = Number(r.policy_version);
  if (!validPolicy(x, y) || !Number.isSafeInteger(v) || v < 0) return false;
  const base = await signedPolicy(db, conversationId);
  if (v < base.policy_version) return false;
  const eff = await localPolicy(db, conversationId);
  const t = stricter(eff, { x, y });
  if (t.x === eff.x && t.y === eff.y) return false;
  // Unknown provenance is treated as per-chat, which only a per-chat
  // signature on this browser supersedes.
  const from = r.scope === "default" ? "default" : "chat";
  const rec: LocalPolicy = { ...t, policy_version: v, conversation_id: conversationId, from };
  await db.apply([[SYNCED + conversationId, rec]], []);
  return true;
}

/**
 * Store a policy this browser just signed and drop the overlays that the
 * signature supersedes: the chat's overlay for a per-chat signature; for a
 * default signature, overlays that came from an older default. Overlays
 * from a per-chat record signed elsewhere stay (the server keeps applying
 * that record over the new default too), as do legacy synced copies.
 */
export async function storeSignedPolicy(db: PolicyStore, scope: string, x: number, y: number, version: number): Promise<void> {
  if (!validPolicy(x, y)) throw new Error("invalid grace policy");
  const dels: string[] = [];
  if (scope === "default") {
    for (const o of await db.list<LocalPolicy>(SYNCED)) {
      if (o.from === "default" && o.conversation_id) dels.push(SYNCED + o.conversation_id);
    }
  } else {
    dels.push(SYNCED + scope);
  }
  const rec: LocalPolicy = { x, y, policy_version: version, scope };
  await db.apply([[SIGNED + scope, rec]], dels);
}

/** Signed records and overlays, for the settings page and tests. */
export async function policyRecords(db: PolicyStore): Promise<{ signed: LocalPolicy[]; synced: LocalPolicy[] }> {
  const all = await db.list<LocalPolicy>(SIGNED);
  return {
    signed: all.filter((p) => !p.synced),
    synced: [...all.filter((p) => p.synced), ...(await db.list<LocalPolicy>(SYNCED))],
  };
}
