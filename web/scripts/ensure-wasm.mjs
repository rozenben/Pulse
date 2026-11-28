// Guard for `npm run build|typecheck|dev` when invoked directly (not through
// the Makefile): web/pkg is a gitignored build output of crates/pulse-wasm, and
// src/core/wasm.ts cannot be typechecked or bundled without it. The Makefile
// targets always rebuild it (`build-wasm`); this hook only fills it in when it
// is missing so a bare `npm run build` on a clean checkout does not die with
// TS2307.
import { existsSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const web = join(dirname(fileURLToPath(import.meta.url)), "..");
const needed = ["pulse_wasm.js", "pulse_wasm.d.ts", "pulse_wasm_bg.wasm"];
if (needed.every((f) => existsSync(join(web, "pkg", f)))) process.exit(0);

console.error("web/pkg is missing: building the WASM core (scripts/build-wasm.sh)");
const r = spawnSync(join(web, "..", "scripts", "build-wasm.sh"), {
  stdio: ["ignore", "inherit", "inherit"],
});
if (r.status !== 0) {
  console.error("building web/pkg failed; run `make build-wasm` from the repo root");
  process.exit(r.status ?? 1);
}
