// IndexedDB record store for the web client's messaging state: the E2EE
// ratchet store, verified messages with their evidence tuples (§17.9),
// local grace chain records, pinned ledger views and drop reports.
const DB = "pulse-msg";
const STORE = "records";

let dbp: Promise<IDBDatabase> | undefined;

function db(): Promise<IDBDatabase> {
  dbp ??= new Promise((res, rej) => {
    const r = indexedDB.open(DB, 1);
    r.onupgradeneeded = () => r.result.createObjectStore(STORE);
    r.onsuccess = () => res(r.result);
    r.onerror = () => rej(r.error);
  });
  return dbp;
}

export async function get<T>(key: string): Promise<T | undefined> {
  const d = await db();
  return new Promise((res, rej) => {
    const r = d.transaction(STORE).objectStore(STORE).get(key);
    r.onsuccess = () => res(r.result as T | undefined);
    r.onerror = () => rej(r.error);
  });
}

/** Write several records atomically (one transaction). */
export async function putAll(entries: [string, unknown][]): Promise<void> {
  const d = await db();
  return new Promise((res, rej) => {
    const t = d.transaction(STORE, "readwrite");
    for (const [k, v] of entries) t.objectStore(STORE).put(v, k);
    t.oncomplete = () => res();
    t.onerror = () => rej(t.error);
  });
}

export async function put(key: string, v: unknown): Promise<void> {
  return putAll([[key, v]]);
}

/** Write and delete several records atomically (one transaction). */
export async function apply(puts: [string, unknown][], dels: string[]): Promise<void> {
  const d = await db();
  return new Promise((res, rej) => {
    const t = d.transaction(STORE, "readwrite");
    for (const k of dels) t.objectStore(STORE).delete(k);
    for (const [k, v] of puts) t.objectStore(STORE).put(v, k);
    t.oncomplete = () => res();
    t.onerror = () => rej(t.error);
  });
}

/** All values whose key starts with `prefix`. */
export async function list<T>(prefix: string): Promise<T[]> {
  const d = await db();
  return new Promise((res, rej) => {
    const r = d
      .transaction(STORE)
      .objectStore(STORE)
      .getAll(IDBKeyRange.bound(prefix, prefix + "\uffff"));
    r.onsuccess = () => res(r.result as T[]);
    r.onerror = () => rej(r.error);
  });
}

export async function clearAll(): Promise<void> {
  const d = await db();
  return new Promise((res) => {
    const t = d.transaction(STORE, "readwrite");
    t.objectStore(STORE).clear();
    t.oncomplete = () => res();
  });
}
