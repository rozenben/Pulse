import { useEffect, useState } from "react";
import { clearKeys } from "../core/dpop.js";
import { loadState } from "../core/state.js";
import { Feed } from "./Feed.js";
import { Chat } from "./Chat.js";
import { Settings } from "./Settings.js";
import { Inbox } from "../core/messaging.js";
import { clearAll } from "../core/idb.js";

let inbox: Inbox | undefined;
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
  useEffect(() => {
    if (signedIn && !inbox) {
      inbox = new Inbox();
      void inbox.start().catch((e) => console.error("inbox", e));
    }
  }, [signedIn]);
  return (
    <main>
      <header>
        <h1>Pulse</h1>
        <nav>
          <a href="#/">Home</a> · <a href="#/chat" data-testid="nav-chat">Messages</a> ·{" "}
          <a href="#/settings" data-testid="nav-settings">Security</a> · <a href="#/outbox">Dev outbox</a>
          {" · "}
          <button
            data-testid="reset"
            onClick={async () => {
              localStorage.clear();
              sessionStorage.clear();
              await clearKeys();
              await clearAll();
              location.reload();
            }}
          >
            Forget this browser
          </button>
        </nav>
      </header>
      {hash === "#/outbox" ? (
        <Outbox />
      ) : !signedIn ? (
        <Onboarding onDone={() => setSignedIn(true)} />
      ) : hash === "#/chat" ? (
        <Chat />
      ) : hash === "#/settings" ? (
        <Settings />
      ) : signedIn ? (
        <Feed />
      ) : <Onboarding onDone={() => setSignedIn(true)} />}
    </main>
  );
}
