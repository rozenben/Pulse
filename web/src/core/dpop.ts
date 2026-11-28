// DPoP (RFC 9449) with a non-extractable WebCrypto P-256 key kept in
// IndexedDB. The private key never leaves the browser's key store.
import { b64url } from "./b64.js";

const DB = "pulse-web";
const STORE = "keys";
const enc = new TextEncoder();

function idb(): Promise<IDBDatabase> {
  return new Promise((res, rej) => {
    const r = indexedDB.open(DB, 1);
    r.onupgradeneeded = () => r.result.createObjectStore(STORE);
    r.onsuccess = () => res(r.result);
    r.onerror = () => rej(r.error);
  });
}

async function idbGet<T>(key: string): Promise<T | undefined> {
  const db = await idb();
  return new Promise((res, rej) => {
    const r = db.transaction(STORE).objectStore(STORE).get(key);
    r.onsuccess = () => res(r.result as T | undefined);
    r.onerror = () => rej(r.error);
  });
}

async function idbPut(key: string, v: unknown): Promise<void> {
  const db = await idb();
  return new Promise((res, rej) => {
    const t = db.transaction(STORE, "readwrite");
    t.objectStore(STORE).put(v, key);
    t.oncomplete = () => res();
    t.onerror = () => rej(t.error);
  });
}

export async function clearKeys(): Promise<void> {
  const db = await idb();
  await new Promise<void>((res) => {
    const t = db.transaction(STORE, "readwrite");
    t.objectStore(STORE).clear();
    t.oncomplete = () => res();
  });
}

export interface DPoPKey {
  pair: CryptoKeyPair;
  jwk: { kty: "EC"; crv: "P-256"; x: string; y: string };
  jkt: string;
}

let cached: DPoPKey | undefined;

export async function dpopKey(): Promise<DPoPKey> {
  if (cached) return cached;
  let pair = await idbGet<CryptoKeyPair>("dpop");
  if (!pair) {
    pair = (await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, false, [
      "sign",
      "verify",
    ])) as CryptoKeyPair;
    await idbPut("dpop", pair);
  }
  const full = await crypto.subtle.exportKey("jwk", pair.publicKey);
  const jwk = { kty: "EC" as const, crv: "P-256" as const, x: full.x!, y: full.y! };
  // RFC 7638 thumbprint: required members in lexicographic order.
  const tp = JSON.stringify({ crv: jwk.crv, kty: jwk.kty, x: jwk.x, y: jwk.y });
  const jkt = b64url(await crypto.subtle.digest("SHA-256", enc.encode(tp)));
  cached = { pair, jwk, jkt };
  return cached;
}

/** A DPoP proof JWT for (method, absolute URL without query). */
export async function dpopProof(method: string, htu: string, accessToken?: string): Promise<string> {
  const k = await dpopKey();
  const header = { typ: "dpop+jwt", alg: "ES256", jwk: k.jwk };
  const claims: Record<string, unknown> = {
    jti: crypto.randomUUID(),
    htm: method,
    htu,
    iat: Math.floor(Date.now() / 1000),
  };
  if (accessToken) claims.ath = b64url(await crypto.subtle.digest("SHA-256", enc.encode(accessToken)));
  const input = `${b64url(enc.encode(JSON.stringify(header)))}.${b64url(enc.encode(JSON.stringify(claims)))}`;
  // WebCrypto ECDSA returns IEEE P1363 r||s, which is the JWS ES256 form.
  const sig = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, k.pair.privateKey, enc.encode(input));
  return `${input}.${b64url(sig)}`;
}
