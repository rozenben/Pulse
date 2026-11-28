// Conversation view: day-grouped bubbles with per-message verification
// badges, the recipient quick-send chip, and the strict-mode composer
// (§5.6.7). This browser's WebAuthn credential never anchors grace (D-15),
// so its composer is always in the Strict state.
import { Fragment, useEffect, useRef, useState } from "react";
import * as m from "../core/messaging.js";
import { Badge, ariaSuffix } from "./Badge.js";
import { Avatar, Button } from "./components.js";
import { Icon } from "./icons.js";
import { nameOf, usePerson } from "./people.js";
import { clock, errText } from "./Chat.js";
import { SaveContactButton } from "./SaveContact.js";

const READ_KEY = "pulse.read.";

function dayLabel(ts: number): string {
  const d = new Date(ts);
  const today = new Date();
  const y = new Date(today.getTime() - 86_400_000);
  if (d.toDateString() === today.toDateString()) return "Today";
  if (d.toDateString() === y.toDateString()) return "Yesterday";
  return d.toLocaleDateString([], { weekday: "short", month: "short", day: "numeric" });
}

function QuickSendChip({ conv, name }: { conv: string; name: string }) {
  const [chains, setChains] = useState<m.LiveChain[]>([]);
  const [now, setNow] = useState(Date.now());
  const [msg, setMsg] = useState<string>();
  useEffect(() => {
    const f = () => {
      setNow(Date.now());
      void m.liveChains(conv).then(setChains);
    };
    f();
    const t = setInterval(f, 1000);
    m.events.addEventListener("change", f);
    return () => {
      clearInterval(t);
      m.events.removeEventListener("change", f);
    };
  }, [conv]);
  const c = chains[0];
  if (!c && !msg) return null;
  return (
    <div className="qs-chip" data-testid="qs-chip" role="status">
      {c ? (
        <>
          <Icon name="link" size={16} />
          <span className="grow">
            {name}: quick-send active until {new Date(c.expires_at).toLocaleTimeString()} (up to {c.y_max} messages,{" "}
            {Math.max(0, Math.ceil((c.expires_at - now) / 1000))} s left)
          </span>
          <Button
            size="sm"
            variant="secondary"
            data-testid="qs-require"
            onClick={async () => {
              try {
                await m.setQuickSend(conv, conv, "off");
                setMsg("Verification required for every message from now on.");
              } catch (e) {
                setMsg(errText(e));
              }
            }}
          >
            Require verification
          </Button>
        </>
      ) : (
        <span className="grow">{msg}</span>
      )}
    </div>
  );
}

export function Conversation({ sel, conv, me, msgs, reload }: { sel: string; conv?: m.Conversation; me?: string; msgs: m.ChatMessage[]; reload: () => void }) {
  const peerId = conv?.members.find((x) => x.user_id !== me)?.user_id;
  const person = usePerson(peerId);
  const name = nameOf(person, "Chat");
  const [draft, setDraft] = useState("");
  const [pending, setPending] = useState<string | undefined>();
  const [err, setErr] = useState<string | undefined>();
  const [busy, setBusy] = useState(false);
  const endRef = useRef<HTMLDivElement>(null);
  const sorted = [...msgs].sort((a, b) => a.client_ts - b.client_ts || (a.grace_index ?? 0) - (b.grace_index ?? 0));
  const lastTs = sorted.length ? sorted[sorted.length - 1].client_ts : 0;

  // Opening a chat reads the server's view of the user's own policy for it.
  // The read can only tighten this browser's copy (see core/messaging.ts).
  useEffect(() => void m.graceInfo(sel).catch(() => undefined), [sel]);
  useEffect(() => {
    if (lastTs > Number(localStorage.getItem(READ_KEY + sel) ?? 0)) localStorage.setItem(READ_KEY + sel, String(lastTs));
    endRef.current?.scrollIntoView({ block: "end" });
  }, [sel, lastTs]);

  const send = async () => {
    if (!draft.trim() || busy) return;
    setBusy(true);
    setErr(undefined);
    try {
      await m.sendText(sel, draft);
      setDraft("");
      setPending(undefined);
      reload();
    } catch (e) {
      // The draft is kept; nothing left this browser without a signature.
      setPending(draft);
      setErr(errText(e));
    } finally {
      setBusy(false);
    }
  };

  let day = "";
  return (
    <div className="conversation" data-testid="chat" data-conversation-id={sel}>
      <div className="chat-head">
        <Avatar name={person ? person.display_name || person.username : "?"} id={peerId} size={36} />
        <div className="grow">
          <div className="conv-name" data-testid="chat-peer-name">{name}</div>
          {person && <div className="xs muted"><bdi dir="ltr">@{person.username}</bdi></div>}
        </div>
        {conv && peerId && <SaveContactButton conversationId={sel} peerId={peerId} />}
      </div>
      {conv && !conv.accepted && (
        <p className="notice info small" data-testid="chat-request">
          {conv.created_by === me ? `Waiting for ${name} to accept your chat request.` : `${name} wants to chat.`}
          {conv.created_by !== me && (
            <Button size="sm" data-testid="accept-conv-inline" onClick={() => m.acceptConversation(sel).then(reload)}>Accept</Button>
          )}
        </p>
      )}
      <QuickSendChip conv={sel} name={name} />
      <ol className="messages" data-testid="messages">
        {sorted.map((x) => {
          const d = dayLabel(x.client_ts);
          const sep = d !== day;
          day = d;
          return (
            <Fragment key={x.message_id}>
              {sep && (
                <li className="day-sep" data-testid="day-sep" role="separator">
                  <span>{d}</span>
                </li>
              )}
              <li
                className={`bubble ${x.dir} ${x.badge === "grace" ? "grace" : ""}`}
                id={`msg-${x.assertion_id ?? x.message_id}`}
                data-testid="msg"
                data-message-id={x.message_id}
                data-dir={x.dir}
                data-badge={x.badge}
                aria-label={`${x.dir === "out" ? "You" : name}: ${x.text}, ${ariaSuffix(x.badge)}`}
              >
                <span className="msg-text" data-testid="msg-text">{x.text}</span>
                <span className="msg-meta">
                  <time className="xs" dateTime={new Date(x.client_ts).toISOString()} title={new Date(x.client_ts).toLocaleString()}>
                    {clock(x.client_ts)}
                  </time>
                  <Badge state={x.badge} anchorId={x.anchor_assertion_id} />
                </span>
              </li>
            </Fragment>
          );
        })}
        {pending && (
          <li className="bubble out pending" data-testid="pending-msg" data-badge="needs-verification" aria-label={`You: ${pending}, ${ariaSuffix("needs-verification")}`}>
            <span className="msg-text">{pending}</span>
            <span className="msg-meta">
              <Badge state="needs-verification" />
            </span>
          </li>
        )}
      </ol>
      <div ref={endRef} />
      <div className="composer-bar">
        {err && (
          <p role="alert" className="notice error" data-testid="msg-error">
            {err}
          </p>
        )}
        <div className="composer-status" data-testid="composer-status" data-mode="strict">
          <Icon name="fingerprint" size={14} /> Each message is verified with your fingerprint or face
        </div>
        <form
          className="composer-row"
          onSubmit={(e) => {
            e.preventDefault();
            void send();
          }}
        >
          <textarea
            data-testid="msg-draft"
            aria-label="Message"
            placeholder="Message"
            rows={1}
            enterKeyHint="send"
            value={draft}
            onChange={(e) => setDraft(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "Enter" && !e.shiftKey && !e.nativeEvent.isComposing) {
                e.preventDefault();
                void send();
              }
            }}
          />
          <button className="btn send-btn" data-testid="msg-send" disabled={busy} aria-label="Verify and send">
            <Icon name="fingerprint" size={18} />
            <span className="send-label">Verify &amp; send</span>
          </button>
        </form>
      </div>
    </div>
  );
}
