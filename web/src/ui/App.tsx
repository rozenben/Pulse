import { useEffect, useState } from "react";
import { clearKeys } from "../core/dpop.js";
import { saveSignupName } from "../core/enroll.js";
import { loadState } from "../core/state.js";
import { Chat } from "./Chat.js";
import { Settings } from "./Settings.js";
import { Inbox } from "../core/messaging.js";
import { clearAll } from "../core/idb.js";
import { Onboarding, Outbox } from "./Onboarding.js";
import { Button, EmptyState } from "./components.js";
import { Route, parseRoute, TABS } from "./route.js";
import { Icon } from "./icons.js";
import { Contacts } from "./Contacts.js";
import { applyTheme } from "./theme.js";

applyTheme();

let inbox: Inbox | undefined;

function useRoute(): Route {
  const [h, setH] = useState(location.hash);
  useEffect(() => {
    const f = () => setH(location.hash);
    addEventListener("hashchange", f);
    return () => removeEventListener("hashchange", f);
  }, []);
  return parseRoute(h);
}

export async function forgetBrowser(): Promise<void> {
  localStorage.clear();
  sessionStorage.clear();
  await clearKeys();
  await clearAll();
  location.hash = "";
  location.reload();
}

export function App() {
  const route = useRoute();
  const [signedIn, setSignedIn] = useState(() => !!loadState().accessToken);
  useEffect(() => {
    if (signedIn && !inbox) {
      inbox = new Inbox();
      void inbox.start().catch((e) => console.error("inbox", e));
    }
    // A sign-up name that could not be saved at approval time is retried.
    if (signedIn && loadState().displayName) void saveSignupName().catch(() => undefined);
  }, [signedIn]);
  // Default route after sign-in is Chats (replace, so Back doesn't bounce).
  useEffect(() => {
    if (signedIn && route.name === "default") history.replaceState(null, "", "#/chats"), dispatchEvent(new HashChangeEvent("hashchange"));
  }, [signedIn, route.name]);

  if (route.name === "outbox") return <Outbox />;
  if (!signedIn) return <Onboarding onDone={() => setSignedIn(true)} onStartOver={forgetBrowser} />;

  const active = route.name === "default" ? "chats" : route.name;
  const title = active === "chats" && route.conversation ? "Chat" : TABS.find((t) => t.name === active)?.label ?? "Pulse";
  return (
    <div className="shell" data-testid="app-shell" data-route={active}>
      <nav className="nav" aria-label="Main">
        <a className="brandmark" href="#/chats"><span className="dot">P</span>Pulse</a>
        {TABS.map((t) => (
          <a key={t.name} className="tab" href={`#/${t.name}`} data-testid={t.testid} aria-current={active === t.name ? "page" : undefined}>
            <span className="ic" aria-hidden="true"><Icon name={t.icon} size={22} /></span>
            <span>{t.label}</span>
          </a>
        ))}
      </nav>
      <div className="main">
        <header className="appbar">
          {active === "chats" && route.conversation ? (
            <Button variant="ghost" size="sm" data-testid="back" aria-label="Back to chats" onClick={() => (location.hash = "#/chats")}><Icon name="back" /></Button>
          ) : (
            <span className="brandmark"><span className="dot">P</span></span>
          )}
          <h1 data-testid="screen-title">{title}</h1>
        </header>
        <main className="content">
          {active === "chats" ? (
            <Chat sel={route.conversation} onSelect={(id) => (location.hash = `#/chats/${encodeURIComponent(id)}`)} />
          ) : active === "contacts" ? (
            <Contacts />
          ) : active === "settings" ? (
            <Settings onForget={forgetBrowser} />
          ) : (
            <EmptyState icon="compass" title="Page not found">
              <a href="#/chats">Go to Chats</a>
            </EmptyState>
          )}
        </main>
      </div>
    </div>
  );
}
