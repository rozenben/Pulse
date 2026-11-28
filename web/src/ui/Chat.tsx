// 1:1 chat (§7, §5.6.7). Only messages that passed local verification are
// rendered; dropped ones exist only as reports (Settings).
import { useCallback, useEffect, useState } from "react";
import { ApiError } from "../core/api.js";
import { PromptCancelled } from "../core/gated.js";
import * as m from "../core/messaging.js";
import { loadState } from "../core/state.js";
import { Badge, ariaSuffix } from "./Badge.js";
import { Avatar, EmptyState } from "./components.js";

function errText(e: unknown): string {
  if (e instanceof ApiError) return e.code;
  if (e instanceof PromptCancelled) return "Biometric verification cancelled — message not sent";
  return String((e as Error)?.message ?? e);
}

export function Chat({ sel, onSelect }: { sel?: string; onSelect: (id: string) => void }) {
  const me = loadState().userId;
  const [convs, setConvs] = useState<m.Conversation[]>([]);
  const [msgs, setMsgs] = useState<m.ChatMessage[]>([]);
  const [draft, setDraft] = useState("");
  const [pending, setPending] = useState<string | undefined>();
  const [peer, setPeer] = useState("");
  const [err, setErr] = useState<string | undefined>();
  const [busy, setBusy] = useState(false);

  const reload = useCallback(async () => {
    try {
      setConvs(await m.conversations());
    } catch (e) {
      setErr(errText(e));
    }
    if (sel) setMsgs(await m.messages(sel));
  }, [sel]);

  useEffect(() => {
    void reload();
    const f = () => void reload();
    m.events.addEventListener("change", f);
    const t = setInterval(f, 3000);
    return () => {
      m.events.removeEventListener("change", f);
      clearInterval(t);
    };
  }, [reload]);

  // Opening a chat reads the server's view of the user's own policy for it.
  // The read can only tighten this browser's copy (see core/messaging.ts).
  useEffect(() => {
    if (sel) void m.graceInfo(sel).catch(() => undefined);
  }, [sel]);

  const send = async () => {
    if (!sel || !draft.trim()) return;
    setBusy(true);
    setErr(undefined);
    try {
      await m.sendText(sel, draft);
      setDraft("");
      setPending(undefined);
    } catch (e) {
      // The draft is kept; nothing left this browser without a signature.
      setPending(draft);
      setErr(errText(e));
    } finally {
      setBusy(false);
    }
  };

  const peerOf = (c: m.Conversation) => c.members.find((x) => x.user_id !== me)?.user_id ?? "?";

  return (
    <section className="chat">
      {!sel && (
      <div className="row" style={{ marginBottom: "var(--s-3)" }}>
        <input data-testid="peer-id" placeholder="usr_… to message" value={peer} onChange={(e) => setPeer(e.target.value)} />
        <button
          className="btn"
          data-testid="start-chat"
          onClick={async () => {
            try {
              await m.startDirect(peer.trim());
              setPeer("");
              await reload();
            } catch (e) {
              setErr(errText(e));
            }
          }}
        >
          Start chat
        </button>
      </div>
      )}
      {!sel && convs.length === 0 && <EmptyState icon="💬" title="No chats yet">Paste a friend's user id above to start a conversation.</EmptyState>}
      <ul data-testid="conversations" hidden={!!sel}>
        {convs.map((c) => (
          <li className="row" key={c.conversation_id} data-testid="conv" data-conversation-id={c.conversation_id} data-peer={peerOf(c)}>
            <button className="list-item btn ghost grow" data-testid="open-conv" onClick={() => onSelect(c.conversation_id)}>
              <Avatar name={peerOf(c)} id={peerOf(c)} />
              {peerOf(c)}
            </button>
            {!c.accepted && c.created_by !== me && (
              <button className="btn sm" data-testid="accept-conv" onClick={() => m.acceptConversation(c.conversation_id).then(reload)}>
                Accept
              </button>
            )}
            {!c.accepted && c.created_by === me && <span> (request sent)</span>}
          </li>
        ))}
      </ul>
      {sel && (
        <div data-testid="chat" data-conversation-id={sel}>
          <ol className="messages" data-testid="messages">
            {msgs.map((x) => (
              <li
                key={x.message_id}
                id={`msg-${x.assertion_id ?? x.message_id}`}
                data-testid="msg"
                data-message-id={x.message_id}
                data-dir={x.dir}
                data-badge={x.badge}
                aria-label={`${x.dir === "out" ? "You" : x.sender_user_id}: ${x.text}, ${ariaSuffix(x.badge)}`}
              >
                <span data-testid="msg-text">{x.text}</span> <Badge state={x.badge} anchorId={x.anchor_assertion_id} />
              </li>
            ))}
          </ol>
          {pending && (
            <div data-testid="pending-msg" data-badge="needs-verification" aria-label={`You: ${pending}, ${ariaSuffix("needs-verification")}`}>
              <span>{pending}</span> <Badge state="needs-verification" />
            </div>
          )}
          <textarea data-testid="msg-draft" value={draft} onChange={(e) => setDraft(e.target.value)} />
          <button className="btn" data-testid="msg-send" disabled={busy} onClick={send}>
            Send (biometric)
          </button>
        </div>
      )}
      {err && (
        <p role="alert" className="notice error" data-testid="msg-error">
          {err}
        </p>
      )}
    </section>
  );
}
