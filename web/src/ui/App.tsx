import { useEffect, useState } from "react";
import { clearKeys } from "../core/dpop.js";
import { loadState } from "../core/state.js";
import { Feed } from "./Feed.js";
import { Onboarding, Outbox } from "./Onboarding.js";

function useHash(): string {
  const [h, setH] = useState(location.hash);
  useEffect(() => {
    const f = () => setH(location.hash);
    addEventListener("hashchange", f);
    return () => removeEventListener("hashchange", f);
  }, []);
  return h;
}

export function App() {
  const hash = useHash();
  const [signedIn, setSignedIn] = useState(() => !!loadState().accessToken);
  return (
    <main>
      <header>
        <h1>Pulse</h1>
        <nav>
          <a href="#/">Home</a> · <a href="#/outbox">Dev outbox</a>
          {" · "}
          <button
            data-testid="reset"
            onClick={async () => {
              localStorage.clear();
              sessionStorage.clear();
              await clearKeys();
              location.reload();
            }}
          >
            Forget this browser
          </button>
        </nav>
      </header>
      {hash === "#/outbox" ? <Outbox /> : signedIn ? <Feed /> : <Onboarding onDone={() => setSignedIn(true)} />}
    </main>
  );
}
