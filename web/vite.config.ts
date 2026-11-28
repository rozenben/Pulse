import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// /v1 (REST and the WebSocket) is proxied to pulsed with the browser's Host
// header preserved, so DPoP `htu` = the page origin + path.
const api = process.env.PULSE_API_URL ?? "http://127.0.0.1:8080";

export default defineConfig({
  plugins: [react()],
  build: { outDir: "build" },
  server: { proxy: { "/v1": { target: api, ws: true, changeOrigin: false } } },
  preview: { proxy: { "/v1": { target: api, ws: true, changeOrigin: false } } },
});
