import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// /v1 (REST and the WebSocket) is proxied to pulsed with the browser's Host
// header preserved, so DPoP `htu` = the page origin + path.
const api = process.env.PULSE_API_URL ?? "http://127.0.0.1:8080";
// Public review mode (scripts/review-public.sh): the tunnel's host name must
// be allowed explicitly (Vite rejects unknown Host headers by default).
const allowedHosts = (process.env.PULSE_ALLOWED_HOSTS ?? "").split(",").map((h) => h.trim()).filter(Boolean);

export default defineConfig({
  plugins: [react()],
  build: { outDir: "build" },
  server: { allowedHosts, proxy: { "/v1": { target: api, ws: true, changeOrigin: false } } },
  preview: { allowedHosts, proxy: { "/v1": { target: api, ws: true, changeOrigin: false } } },
});
