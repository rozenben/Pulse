import { createRoot } from "react-dom/client";
import { App } from "./ui/App.js";
import { pulseCore } from "./core/wasm.js";

// Exposed for diagnostics and the e2e suite (digest parity with the Rust vectors).
(window as any).pulseCore = pulseCore;
if (import.meta.env.DEV) {
  // Dev-server only: lets the e2e suite drive raw protocol calls with this
  // browser's own DPoP key and WebAuthn credential. Not in production builds.
  void Promise.all([import("./core/api.js"), import("./core/gated.js"), import("./core/dpop.js"), import("./core/state.js")]).then(
    ([api, gated, dpop, state]) => ((window as any).pulseDev = { ...api, ...gated, ...dpop, ...state }),
  );
}
createRoot(document.getElementById("root")!).render(<App />);
