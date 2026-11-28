// Stable public URL via an ngrok static domain (optional; used by
// scripts/review-public.sh when NGROK_AUTHTOKEN and NGROK_DOMAIN are set).
// Uses the pinned @ngrok/ngrok package (installed in the toolbox image, or
// into .dev/tools on first use). Prints "url=<https://...>" and stays up.
import { createRequire } from "node:module";
const require = createRequire(import.meta.url);
let ngrok;
for (const p of [process.env.PULSE_NGROK_MODULE, "@ngrok/ngrok", "/opt/pulse-tools/node_modules/@ngrok/ngrok"].filter(Boolean)) {
  try { ngrok = require(p); break; } catch {}
}
if (!ngrok) { console.error("@ngrok/ngrok is not installed"); process.exit(1); }
const [addr] = process.argv.slice(2);
const domain = process.env.NGROK_DOMAIN;
if (!process.env.NGROK_AUTHTOKEN || !domain) { console.error("NGROK_AUTHTOKEN and NGROK_DOMAIN are required"); process.exit(2); }
const l = await ngrok.forward({ addr, domain, authtoken_from_env: true });
console.log("url=" + l.url());
const stop = async () => { await ngrok.disconnect().catch(() => {}); process.exit(0); };
process.on("SIGTERM", stop);
process.on("SIGINT", stop);
setInterval(() => {}, 1 << 30);
