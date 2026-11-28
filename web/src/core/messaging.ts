// Web messaging engine (§7, §17, §5.6.3). All cryptography — ledger
// verification, Double Ratchet capsules, the §7.3 checks and the grace chain
// checks — runs in the Rust core (WASM). This module only moves bytes:
// verify → persist (IndexedDB) → ack. A message that fails any check is
// dropped and reported, never rendered (INV-27).
import { api } from "./api.js";
import { dpopProof } from "./dpop.js";
import { signAssertion } from "./gated.js";
import * as db from "./idb.js";
import * as pol from "./policy.js";
import { loadState } from "./state.js";
import { pulseCore } from "./wasm.js";

export type Badge = "verified" | "grace";

export interface ChatMessage {
  message_id: string;
  conversation_id: string;
  conversation_seq?: number;
  dir: "in" | "out";
  sender_user_id: string;
  credential_id: string;
  text: string;
  badge: Badge;
  digest: string;
  content_hash: string;
  client_ts: number;
  assertion_id?: string;
  anchor_assertion_id?: string;
  anchor_message_id?: string;
  grace_index?: number;
  evidence: unknown;
  evidence_id?: string;
  stored_at: number;
}

export interface DropReport {
  message_id: string;
  conversation_id: string;
  code: string;
  detail: string;
  at: number;
}

interface ChainRec {
  anchor_assertion_id: string;
  anchor_message_id: string;
  conversation_id: string;
  sender_user_id: string;
  sender_credential_id: string;
  anchor_digest: string;
  anchor_client_ts: number;
  grant: unknown;
  next_index: number;
  last_digest: string;
  ended_reason?: string;
}

export interface Conversation {
  conversation_id: string;
  kind: string;
  accepted: boolean;
  created_by: string;
  members: { user_id: string; left?: boolean }[];
}

/** Change notifications for the UI. */
export const events = new EventTarget();
const changed = () => events.dispatchEvent(new Event("change"));

// ---------------------------------------------------------------- E2EE store

async function loadStore(): Promise<string> {
  const s = await db.get<string>("e2ee");
  if (s) return s;
  const st = loadState();
  const sec = st.e2eeSecrets;
  if (!sec?.identity_seed || !sec?.spk_private || !st.credentialId) throw new Error("E2EE keys missing on this browser");
  const core = await pulseCore();
  const fresh = core.e2eeStoreNew(sec.identity_seed, st.credentialId, 1, sec.spk_private);
  await db.put("e2ee", fresh);
  return fresh;
}

/** The Rust side embeds the new store as a JSON object; persist it as a string. */
const storeStr = (s: unknown): string => (typeof s === "string" ? s : JSON.stringify(s));

// One writer at a time for the ratchet store (send and receive interleave).
let lock: Promise<unknown> = Promise.resolve();
function serial<T>(f: () => Promise<T>): Promise<T> {
  const p = lock.then(f, f);
  lock = p.catch(() => undefined);
  return p;
}

// -------------------------------------------------------------------- ledger

/**
 * A real verification failure (the native engine's `Fail::Drop`): the item
 * is reported and never rendered or acked. Every other exception (network,
 * HTTP 429/5xx, IndexedDB) is transient (`Fail::Hard`): the item stays
 * unreported and unacked and is retried at the next `message.sync`.
 */
export class VerifyError extends Error {
  constructor(readonly code: string, detail: string) {
    super(`${code}: ${detail}`);
  }
}

/** Fetch, verify and pin a user's device ledger (fork → VerifyError). */
export async function ledgerView(userId: string): Promise<any> {
  const core = await pulseCore();
  const resp = await api("GET", `/v1/users/${userId}/credentials`); // transient on failure
  const pinned = await db.get<string>("pin:" + userId);
  let view: string;
  try {
    view = core.verifyLedger(JSON.stringify(resp), userId, pinned ?? null);
  } catch (e) {
    const s = String((e as Error)?.message ?? e);
    const code = /LEDGER_FORK/.test(s) ? "LEDGER_FORK" : "LEDGER_INVALID";
    throw new VerifyError(code, s);
  }
  await db.put("pin:" + userId, view);
  return JSON.parse(view);
}

// ------------------------------------------------- own incoming grace policy
//
// The rules live in ./policy.ts: values this browser signed are the base,
// server-reported values are a tighten-only overlay, and grace items are
// checked against the result, never against the server's claim (INV-27).

export type LocalPolicy = pol.LocalPolicy;

/** Effective local policy for a chat. */
export const localPolicy = (conversationId: string): Promise<LocalPolicy> => pol.localPolicy(db, conversationId);

/** Signed records and server-synced overlays (settings page, tests). */
export const policyRecords = () => pol.policyRecords(db);

/** An incoming quick-send chain that is still live (recipient chip, §5.6.7). */
export interface LiveChain {
  anchor_assertion_id: string;
  sender_user_id: string;
  expires_at: number;
  y_max: number;
  used: number;
}

/**
 * Live incoming chains for a chat, derived only from verified anchor grants
 * stored by this browser (never a server claim).
 */
export async function liveChains(conversationId: string, now = Date.now()): Promise<LiveChain[]> {
  const out: LiveChain[] = [];
  for (const c of await db.list<ChainRec>("chain:")) {
    if (c.ended_reason || c.conversation_id !== conversationId) continue;
    const g = (c.grant ?? {}) as { x_s?: number; y_max?: number };
    const xs = Number(g.x_s ?? 0), y = Number(g.y_max ?? 0);
    const expires = c.anchor_client_ts + xs * 1000;
    const used = c.next_index - 1;
    if (xs > 0 && expires > now && used < y) {
      out.push({ anchor_assertion_id: c.anchor_assertion_id, sender_user_id: c.sender_user_id, expires_at: expires, y_max: y, used });
    }
  }
  return out;
}

/** Mark local grace chains ended (all chats when `conversationId` is null). */
async function endLocalChains(conversationId: string | null, reason: string): Promise<void> {
  const chains = await db.list<ChainRec>("chain:");
  for (const c of chains) {
    if (c.ended_reason) continue;
    if (conversationId !== null && c.conversation_id !== conversationId) continue;
    await db.put("chain:" + c.anchor_assertion_id, { ...c, ended_reason: reason });
  }
}

// ------------------------------------------------------------- conversations

export async function conversations(): Promise<Conversation[]> {
  const r = await api<{ conversations: Conversation[] }>("GET", "/v1/conversations");
  return r.conversations ?? [];
}

export async function startDirect(peerUserId: string): Promise<string> {
  const r = await api<{ conversation_id: string }>("POST", "/v1/conversations", {
    kind: "DIRECT",
    peer_user_id: peerUserId,
  });
  return r.conversation_id;
}

export async function acceptConversation(id: string): Promise<void> {
  await api("POST", `/v1/conversations/${id}/accept`, {});
}

export async function messages(conversationId: string): Promise<ChatMessage[]> {
  const all = await db.list<ChatMessage>("msg:");
  return all
    .filter((m) => m.conversation_id === conversationId)
    .sort((a, b) => (a.client_ts - b.client_ts) || ((a.grace_index ?? 0) - (b.grace_index ?? 0)));
}

export const allMessages = () => db.list<ChatMessage>("msg:");
export const reports = () => db.list<DropReport>("report:");

// ---------------------------------------------------------------------- send

/** Seal → sign (one biometric prompt) → capsules → submit (§3.5 order). */
export async function sendText(conversationId: string, text: string): Promise<ChatMessage> {
  const st = loadState();
  const me = st.userId!;
  const myCred = st.credentialId!;
  const core = await pulseCore();
  const conv = (await conversations()).find((c) => c.conversation_id === conversationId);
  if (!conv) throw new Error("unknown conversation");
  const sealed = JSON.parse(core.seal("text", new TextEncoder().encode(text), conversationId, myCred));
  // Verified ledgers for every member: capsules go only to ledgered, live
  // credentials (never to server-announced keys).
  const views: any[] = [];
  for (const m of conv.members.filter((x) => !x.left)) views.push(await ledgerView(m.user_id));
  const own = views.find((v) => v.user_id === me)?.credentials.find((c: any) => c.credential_id === myCred);
  if (!own) throw new Error("this browser's credential is not in its own ledger");
  // The prompt happens before any capsule exists; a refused prompt (UV=false)
  // throws here and nothing is sent.
  const env = await signAssertion("MESSAGE_SEND", { type: "conversation", id: conversationId }, sealed.content_hash);
  return serial(async () => {
    let store = await loadStore();
    const envs: { device_id: string; capsule: unknown }[] = [];
    for (const view of views) {
      const live = view.credentials.filter(
        (c: any) => c.ended_seq == null && c.credential_id !== myCred && c.device_id && c.identity_key,
      );
      if (live.some((c: any) => !core.e2eeHasSession(store, c.credential_id))) {
        const b = await api<{ bundles: any[] }>("GET", `/v1/users/${view.user_id}/prekey-bundles`);
        for (const bundle of b.bundles ?? []) {
          if (core.e2eeHasSession(store, bundle.credential_id)) continue;
          if (!live.some((c: any) => c.credential_id === bundle.credential_id)) continue;
          try {
            store = core.e2eeStartSession(store, JSON.stringify(bundle), JSON.stringify(view));
          } catch {
            /* a bundle that does not verify against the ledger is skipped */
          }
        }
      }
      for (const c of live) {
        if (!core.e2eeHasSession(store, c.credential_id)) continue;
        const r = JSON.parse(
          core.e2eeEncryptCapsule(store, c.credential_id, sealed.capsule, JSON.stringify(env), own.public_key),
        );
        store = storeStr(r.store);
        envs.push({ device_id: c.device_id, capsule: r.message });
      }
    }
    await db.put("e2ee", store); // ratchet state durable before anything leaves
    const ack = await api<any>("POST", "/v1/messages", {
      conversation_id: conversationId,
      ciphertext: sealed.c,
      recipient_envelopes: envs,
      action_assertion: env,
    });
    const msg: ChatMessage = {
      message_id: ack.message_id,
      conversation_id: conversationId,
      conversation_seq: ack.conversation_seq,
      dir: "out",
      sender_user_id: me,
      credential_id: myCred,
      text,
      badge: "verified",
      digest: core.assertionDigest(JSON.stringify(env.signed_payload)),
      content_hash: sealed.content_hash,
      client_ts: env.signed_payload.client_ts,
      assertion_id: ack.assertion_id,
      evidence: { p: sealed.p, r: sealed.r, k_c: sealed.k_c, iv: sealed.iv, assertion: env, bav_receipt_sig: ack.bav_receipt_sig },
      stored_at: Date.now(),
    };
    await db.put("msg:" + msg.message_id, msg);
    changed();
    return msg;
  });
}

// ------------------------------------------------------------------- receive

async function report(item: any, code: string, detail: string): Promise<void> {
  const r: DropReport = { message_id: item.message_id, conversation_id: item.conversation_id, code, detail, at: Date.now() };
  console.warn("pulse: dropped unverifiable message", r);
  await db.put("report:" + item.message_id, r);
  changed();
}

/**
 * Verify one `message.new` item; returns true when it may be acked, false
 * when it was dropped and reported. Throws on transient errors (network,
 * storage, local state): the caller neither reports nor acks, so the next
 * `message.sync` retries the item.
 */
async function processItem(item: any): Promise<boolean> {
  try {
    return await verifyItem(item);
  } catch (e) {
    if (e instanceof VerifyError) {
      await report(item, e.code, e.message);
      return false;
    }
    throw e;
  }
}

async function verifyItem(item: any): Promise<boolean> {
  const core = await pulseCore();
  if (await db.get("report:" + item.message_id)) return false;
  const prev = await db.get<ChatMessage>("msg:" + item.message_id);
  if (prev) return true; // already verified and persisted: just re-ack
  const itemJson = JSON.stringify(item);
  let signer: { actor_id?: string };
  try {
    signer = JSON.parse(core.itemSigner(itemJson));
  } catch (e) {
    await report(item, "ASSERTION_MALFORMED", String(e));
    return false;
  }
  if (!signer.actor_id || signer.actor_id !== item.sender_user_id) {
    await report(item, "SENDER_MISMATCH", "assertion actor is not the routed sender");
    return false;
  }
  const view = JSON.stringify(await ledgerView(signer.actor_id));
  const store = await loadStore();
  if (core.isGraceItem(itemJson)) {
    const anchorId = item.assertion?.signed_payload?.anchor_assertion_id ?? "";
    const chain = await db.get<ChainRec>("chain:" + anchorId);
    // This browser's own policy copy, never the server's claim (INV-27).
    const local = await localPolicy(item.conversation_id);
    const pol = { x: local.x, y: local.y };
    const r = JSON.parse(core.receiveGrace(store, itemJson, view, chain ? JSON.stringify(chain) : null, JSON.stringify(pol)));
    if (!r.ok) {
      if (chain) await db.put("chain:" + anchorId, { ...chain, ended_reason: r.code });
      await report(item, r.code, r.detail);
      return false;
    }
    const msg: ChatMessage = {
      message_id: item.message_id, conversation_id: item.conversation_id, conversation_seq: item.conversation_seq,
      dir: "in", sender_user_id: item.sender_user_id, credential_id: chain!.sender_credential_id, text: r.text,
      badge: "grace", digest: r.digest, content_hash: r.content_hash, client_ts: r.client_ts,
      assertion_id: item.assertion_id, anchor_assertion_id: anchorId, anchor_message_id: chain!.anchor_message_id,
      grace_index: r.grace_index, evidence: r.evidence, evidence_id: r.evidence_id, stored_at: Date.now(),
    };
    await db.putAll([
      ["e2ee", storeStr(r.store)],
      ["msg:" + msg.message_id, msg],
      ["chain:" + anchorId, { ...chain!, next_index: r.grace_index + 1, last_digest: r.digest }],
    ]);
    return true;
  }
  const r = JSON.parse(core.receiveMessage(store, itemJson, view));
  if (!r.ok) {
    await report(item, r.code, r.detail);
    return false;
  }
  const msg: ChatMessage = {
    message_id: item.message_id, conversation_id: item.conversation_id, conversation_seq: item.conversation_seq,
    dir: "in", sender_user_id: item.sender_user_id, credential_id: r.credential_id, text: r.text, badge: "verified",
    digest: r.digest, content_hash: r.content_hash, client_ts: r.client_ts, assertion_id: item.assertion_id,
    evidence: r.evidence, evidence_id: r.evidence_id, stored_at: Date.now(),
  };
  const writes: [string, unknown][] = [["e2ee", storeStr(r.store)], ["msg:" + msg.message_id, msg]];
  if (r.grant) {
    const c: ChainRec = {
      anchor_assertion_id: item.assertion_id, anchor_message_id: item.message_id,
      conversation_id: item.conversation_id, sender_user_id: item.sender_user_id,
      sender_credential_id: r.credential_id, anchor_digest: r.digest, anchor_client_ts: r.client_ts,
      grant: r.grant, next_index: 1, last_digest: r.digest,
    };
    writes.push(["chain:" + item.assertion_id, c]);
  }
  await db.putAll(writes); // evidence durable before the ack (INV-34)
  return true;
}

// ----------------------------------------------------------------- WebSocket

/** Delivery connection: sync, verify sequentially, ack after persistence. */
export class Inbox {
  private ws?: WebSocket;
  private n = 0;
  private stopped = false;
  private timer?: ReturnType<typeof setInterval>;
  private queue: Promise<void> = Promise.resolve();
  status: "connecting" | "open" | "closed" = "closed";

  async start(): Promise<void> {
    this.stopped = false;
    const st = loadState();
    const path = "/v1/ws";
    const proof = await dpopProof("GET", location.origin + path, st.accessToken);
    const url = `${location.origin.replace(/^http/, "ws")}${path}?access_token=${encodeURIComponent(
      st.accessToken ?? "",
    )}&dpop=${encodeURIComponent(proof)}`;
    this.status = "connecting";
    const ws = new WebSocket(url);
    this.ws = ws;
    ws.onopen = () => {
      this.status = "open";
      this.sync();
      this.timer = setInterval(() => this.sync(), 2000);
      changed();
    };
    ws.onmessage = (ev) => {
      let f: any;
      try {
        f = JSON.parse(String(ev.data));
      } catch {
        return;
      }
      this.queue = this.queue.then(() => this.onFrame(f)).catch((e) => console.error("pulse inbox", e));
    };
    ws.onclose = () => {
      this.status = "closed";
      clearInterval(this.timer);
      changed();
      if (!this.stopped) setTimeout(() => void this.start().catch(() => undefined), 2000);
    };
  }

  stop(): void {
    this.stopped = true;
    clearInterval(this.timer);
    this.ws?.close();
  }

  private send(op: string, d: unknown): void {
    if (this.ws?.readyState === WebSocket.OPEN) this.ws.send(JSON.stringify({ op, id: `w${++this.n}`, d }));
  }

  sync(): void {
    this.send("message.sync", {});
  }

  private async onFrame(f: any): Promise<void> {
    if (f.op === "message.new") {
      const ok = await serial(() => processItem(f.d)).catch((e) => {
        // Transient (network, 429/5xx, storage): no report, no ack; the
        // periodic `message.sync` redelivers and the item is retried.
        console.warn("pulse: transient error, will retry", f.d?.message_id, e);
        return false;
      });
      if (ok) {
        this.send("message.delivery_ack", { message_id: f.d.message_id });
        changed();
      }
    } else if (f.op === "notice" && f.d?.item_id) {
      this.send("notice.ack", { item_id: f.d.item_id });
    }
  }
}

// -------------------------------------------------------- quick-send policy

export type QuickMode = "off" | "default" | "custom";

/**
 * Server's grace view for a chat. The reported own policy is recorded only
 * as a tighten-only overlay for that chat; it never replaces or loosens a
 * policy this browser signed, for the chat or for the default.
 */
export async function graceInfo(conversationId: string): Promise<any> {
  const info = await api<any>("GET", `/v1/conversations/${conversationId}/grace`);
  await serial(() => pol.syncPolicy(db, conversationId, info?.own_policy));
  return info;
}

/**
 * Sign and submit GRACE_POLICY_SET for one chat (or "default"). Off is
 * (0, 0); Default is 60 s / 5; Custom is (x, y). Tightening ends the
 * sender's live chain server-side (INV-26).
 */
/** The quick-send setting this browser signed for a scope ("default" = all chats, or one chat), for the settings page. */
export async function getQuickSend(scope: string): Promise<{ mode: QuickMode; x: number; y: number }> {
  const p =
    scope === "default"
      ? ((await db.get<pol.LocalPolicy>(pol.SIGNED + "default")) ?? pol.BUILTIN_POLICY)
      : await pol.signedPolicy(db, scope);
  if (p.x === 0 || p.y === 0) return { mode: "off", x: 60, y: 5 };
  if (p.x === 60 && p.y === 5) return { mode: "default", x: 60, y: 5 };
  return { mode: "custom", x: p.x, y: p.y };
}

export async function setQuickSend(scope: string, headConversation: string, mode: QuickMode, x = 60, y = 5) {
  const [px, py] = mode === "off" ? [0, 0] : mode === "default" ? [60, 5] : [x, y];
  if (!pol.validPolicy(px, py)) throw new Error("Quick send must be 15–120 s and 1–10 messages, or Off");
  const head = (await graceInfo(headConversation)).own_policy?.policy_version ?? 1;
  const version = Number(head) + 1;
  const core = await pulseCore();
  const rec = core.canonicalize(JSON.stringify({ conversation_id: scope, x: px, y: py, policy_version: version }));
  const ch = core.contentHash(new TextEncoder().encode(rec));
  const st = loadState();
  const target = scope === "default" ? { type: "user", id: st.userId! } : { type: "conversation", id: scope };
  const env = await signAssertion("GRACE_POLICY_SET", target as any, ch);
  const res = await api("POST", "/v1/grace/policy", { scope, x: px, y: py, policy_version: version, action_assertion: env });
  // The signed value becomes this browser's own copy, and every local chain
  // in scope ends (any change ends live chains; the default scope ends all).
  await serial(async () => {
    await pol.storeSignedPolicy(db, scope, px, py, version);
    await endLocalChains(scope === "default" ? null : scope, "POLICY_CHANGED");
  });
  changed();
  return res;
}
