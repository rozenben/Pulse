import "./ui/styles.css";
import "./ui/layout.css";
import { createRoot } from "react-dom/client";
import { App } from "./ui/App.js";
import { pulseCore } from "./core/wasm.js";

// Exposed for diagnostics and the e2e suite (digest parity with the Rust vectors).
(window as any).pulseCore = pulseCore;
if (import.meta.env.DEV) {
  // Dev-server only: lets the e2e suite drive raw protocol calls with this
  // browser's own DPoP key and WebAuthn credential. Not in production builds.
  void Promise.all([import("./core/api.js"), import("./core/gated.js"), import("./core/dpop.js"), import("./core/state.js"), import("./core/messaging.js")]).then(
    ([api, gated, dpop, state, messaging]) => ((window as any).pulseDev = { ...api, ...gated, ...dpop, ...state, messaging }),
  );
}
// Installable app (PWA): the service worker caches only the app shell.
// Production builds only, so the dev server (and its HMR) is never cached.
if (import.meta.env.PROD && "serviceWorker" in navigator) {
  window.addEventListener("load", () => void navigator.serviceWorker.register("/sw.js").catch(() => undefined));
}
createRoot(document.getElementById("root")!).render(<App />);
