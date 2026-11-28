// Loads the Rust core (pulse-wasm). Every canonical payload, digest and
// content hash the browser signs is produced by the same crate as the BAV.
import init, * as core from "../../pkg/pulse_wasm.js";

let ready: Promise<typeof core> | undefined;

export function pulseCore(): Promise<typeof core> {
  ready ??= init().then(() => core);
  return ready;
}

/** sha256:<hex> of JCS(value), via the Rust core. */
export async function jcsHash(value: unknown): Promise<string> {
  const c = await pulseCore();
  const canon = c.canonicalize(JSON.stringify(value));
  return c.contentHash(new TextEncoder().encode(canon));
}
