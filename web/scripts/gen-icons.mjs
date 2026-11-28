// Regenerates the PWA icon set (public/icons/*.png) from public/icons/logo.svg
// by rendering it in headless Chromium. Run: node scripts/gen-icons.mjs
import { createRequire } from "node:module";
import { readFileSync, writeFileSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";

const require = createRequire(import.meta.url);
let pw;
for (const p of ["playwright", "/opt/node-tools/node_modules/playwright"]) { try { pw = require(p); break; } catch {} }
const dir = join(dirname(fileURLToPath(import.meta.url)), "..", "public", "icons");
const svg = readFileSync(join(dir, "logo.svg"), "utf8");
// [file, size, rounded corners (non-maskable "any" icons look nicer rounded)]
const out = [["icon-192.png", 192, true], ["icon-512.png", 512, true], ["maskable-512.png", 512, false],
  ["maskable-192.png", 192, false], ["apple-touch-icon.png", 180, false], ["favicon-32.png", 32, true]];
const browser = await pw.chromium.launch();
const page = await browser.newPage();
for (const [name, size, round] of out) {
  await page.setViewportSize({ width: size, height: size });
  const r = round ? Math.round(size * 0.2) : 0;
  await page.setContent(`<html><body style="margin:0;background:transparent">
    <div style="width:${size}px;height:${size}px;border-radius:${r}px;overflow:hidden">
    ${svg.replace("<svg ", `<svg width="${size}" height="${size}" `)}</div></body></html>`);
  writeFileSync(join(dir, name), await page.screenshot({ omitBackground: true }));
}
await browser.close();
console.log("icons written to", dir);
