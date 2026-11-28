// Chats (§7, §5.6.7): conversation list, "New chat" by phone or @username,
// and the conversation view. Only messages that passed local verification
// are rendered; dropped ones exist only as reports (Settings).
import { useCallback, useEffect, useState } from "react";
import { ApiError } from "../core/api.js";
import { PromptCancelled } from "../core/gated.js";
import * as m from "../core/messaging.js";
import { loadState } from "../core/state.js";
import { Avatar, Button, EmptyState, Sheet, friendlyError } from "./components.js";
import { Icon } from "./icons.js";
import { lookup, nameOf, usePerson, atHandle } from "./people.js";
import { Conversation } from "./Conversation.js";
import { Contact, cachedContacts, listContacts, matchContacts } from "../core/contacts.js";
import { chatWith } from "./Contacts.js";
import { ContactEditor } from "./ContactEditor.js";
import { PhoneInput } from "./PhoneInput.js";

export function errText(e: unknown): string {
  if (e instanceof ApiError) return e.code;
  if (e instanceof PromptCancelled) return "Biometric verification cancelled — message not sent";
  return String((e as Error)?.message ?? e);
}

const READ_KEY = "pulse.read.";
const lastRead = (c: string) => Number(localStorage.getItem(READ_KEY + c) ?? 0);

export function clock(ts: number): string {
  return new Date(ts).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
}
function listTime(ts: number): string {
  const d = new Date(ts);
  return d.toDateString() === new Date().toDateString() ? clock(ts) : d.toLocaleDateString([], { month: "short", day: "numeric" });
}
const peerOf = (c: m.Conversation, me?: string) => c.members.find((x) => x.user_id !== me)?.user_id ?? "?";

function ConvRow({ c, me, last, onSelect, reload }: { c: m.Conversation; me?: string; last?: m.ChatMessage; onSelect: (id: string) => void; reload: () => void }) {
  const pid = peerOf(c, me);
  const person = usePerson(pid);
  const name = nameOf(person, "Unknown");
  const unread = !!last && last.dir === "in" && last.client_ts > lastRead(c.conversation_id);
  const preview = last ? (
    <>
      <Icon name={last.badge === "grace" ? "link" : "shield"} size={12} />
      <span className="sr-only">{last.badge === "grace" ? "grace:" : "verified:"}</span> {last.dir === "out" ? "You: " : ""}
      {last.text}
    </>
  ) : !c.accepted ? (c.created_by === me ? "Request sent — waiting for them to accept" : "Wants to chat with you") : "No messages yet";
  return (
    <li className="conv-row" data-testid="conv" data-conversation-id={c.conversation_id} data-peer={pid} data-unread={unread ? "1" : "0"}>
      <button className="list-item conv-open" data-testid="open-conv" onClick={() => onSelect(c.conversation_id)}>
        <Avatar name={person ? person.display_name || person.username : "?"} id={pid} size={48} />
        <span className="conv-body">
          <span className="conv-top">
            <span className="conv-name" data-testid="conv-name">{name}</span>
            {last && <span className="conv-time xs">{listTime(last.client_ts)}</span>}
          </span>
          <span className="conv-bottom">
            <span className="conv-preview small" data-testid="conv-preview">{preview}</span>
            {unread && <span className="unread-dot" data-testid="unread" aria-label="unread" />}
          </span>
        </span>
      </button>
      {!c.accepted && c.created_by !== me && (
        <Button size="sm" data-testid="accept-conv" onClick={() => m.acceptConversation(c.conversation_id).then(reload)}>
          Accept
        </Button>
      )}
    </li>
  );
}

function NewChat({ open, onClose, onStarted }: { open: boolean; onClose: () => void; onStarted: (id: string) => void }) {
  // Phone mode: q is the E.164 number (empty until valid). Text mode: a
  // saved contact's name or an exact @username.
  const [mode, setMode] = useState<"phone" | "text">("phone");
  const [q, setQ] = useState("");
  const [phoneKey, setPhoneKey] = useState(0);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string>();
  const [contacts, setContacts] = useState<Contact[]>(() => cachedContacts() ?? []);
  const [saving, setSaving] = useState(false);
  useEffect(() => {
    if (open) void listContacts().then(setContacts, () => undefined);
  }, [open]);
  const matches = matchContacts(contacts, q).slice(0, 8);
  const handleInit = () => {
    const t = q.trim();
    return mode === "phone" ? { phone: t } : { username: t.replace(/^@/, "") };
  };
  const open1 = async (c: Contact) => {
    setBusy(true);
    setErr(undefined);
    try {
      const id = await chatWith(c);
      setQ("");
      setPhoneKey((k) => k + 1);
      onStarted(id);
    } catch (e) {
      setErr(e instanceof ApiError ? friendlyError(e) : String((e as Error)?.message ?? e));
    } finally {
      setBusy(false);
    }
  };
  const go = async () => {
    if (!q.trim()) return;
    setBusy(true);
    setErr(undefined);
    try {
      const p = await lookup(q);
      const id = await m.startDirect(p.user_id);
      setQ("");
      setPhoneKey((k) => k + 1);
      onStarted(id);
    } catch (e) {
      setErr((e as ApiError)?.code === "NOT_FOUND" ? "No one on Pulse has that phone number or username." : friendlyError(e));
    } finally {
      setBusy(false);
    }
  };
  return (
    <Sheet open={open} onClose={onClose} title="New chat">
      <form
        className="stack"
        data-testid="new-chat-sheet"
        onSubmit={(e) => {
          e.preventDefault();
          void go();
        }}
      >
        <div className="seg" role="tablist" aria-label="Find by">
          <button type="button" role="tab" aria-selected={mode === "phone"} className={`btn sm ${mode === "phone" ? "" : "secondary"}`}
            data-testid="new-chat-mode-phone" onClick={() => (setMode("phone"), setQ(""), setErr(undefined))}>Phone number</button>
          <button type="button" role="tab" aria-selected={mode === "text"} className={`btn sm ${mode === "text" ? "" : "secondary"}`}
            data-testid="new-chat-mode-username" onClick={() => (setMode("text"), setQ(""), setErr(undefined))}>@username or name</button>
        </div>
        {mode === "phone" ? (
          <>
            <p className="small muted">Choose the country and type the number. Only exact matches are found.</p>
            <PhoneInput key={phoneKey} id="peer-phone" testId="peer-id" autoFocus onChange={(v) => setQ(v.e164 ?? "")} />
          </>
        ) : (
          <>
            <p className="small muted">Type a saved contact's name or an exact @username.</p>
            <input
              data-testid="peer-id-username"
              aria-label="Username or contact name"
              placeholder="@username"
              autoFocus
              autoCapitalize="none"
              autoCorrect="off"
              value={q}
              onChange={(e) => setQ(e.target.value)}
            />
          </>
        )}
        {matches.length > 0 && (
          <ul className="new-chat-contacts" data-testid="new-chat-contacts" aria-label="Matching contacts">
            {matches.map((c) => (
              <li key={c.contact_id}>
                <button type="button" className="list-item contact-open" data-testid="new-chat-contact" disabled={busy} onClick={() => void open1(c)}>
                  <Avatar name={c.display_name} id={c.linked_user_id ?? c.contact_id} size={32} />
                  <span className="conv-body">
                    <span className="conv-name">{c.display_name}</span>
                    <span className="xs muted contact-sub">{c.phone_e164 ?? atHandle(c.username ?? "")}</span>
                  </span>
                  {c.on_pulse && <span className="badge brand">On Pulse</span>}
                </button>
              </li>
            ))}
          </ul>
        )}
        {err && <p role="alert" className="notice error" data-testid="new-chat-error">{err}</p>}
        <Button block data-testid="start-chat" disabled={busy || !q.trim()}>
          <Icon name="chat" /> Start chat
        </Button>
        {q.trim() && matches.length === 0 && (
          <Button type="button" block variant="ghost" data-testid="new-chat-save-contact" onClick={() => setSaving(true)}>
            <Icon name="user-plus" /> Save as contact
          </Button>
        )}
      </form>
      <ContactEditor
        open={saving}
        initial={handleInit()}
        onClose={(c) => {
          setSaving(false);
          if (c) void listContacts().then(setContacts, () => undefined);
        }}
      />
    </Sheet>
  );
}

export function Chat({ sel, onSelect }: { sel?: string; onSelect: (id: string) => void }) {
  const me = loadState().userId;
  const [convs, setConvs] = useState<m.Conversation[] | null>(null);
  const [all, setAll] = useState<m.ChatMessage[]>([]);
  const [err, setErr] = useState<string | undefined>();
  const [sheet, setSheet] = useState(false);

  const reload = useCallback(async () => {
    try {
      setConvs(await m.conversations());
    } catch (e) {
      setErr(errText(e));
    }
    setAll(await m.allMessages());
  }, []);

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

  const lastOf = (id: string) =>
    all.filter((x) => x.conversation_id === id).reduce<m.ChatMessage | undefined>((a, b) => (!a || b.client_ts >= a.client_ts ? b : a), undefined);
  const sorted = [...(convs ?? [])].sort((a, b) => (lastOf(b.conversation_id)?.client_ts ?? 0) - (lastOf(a.conversation_id)?.client_ts ?? 0));
  const selConv = convs?.find((c) => c.conversation_id === sel);

  return (
    <section className="chat">
      {!sel && (
        <div className="list-head">
          <span className="small muted">{convs ? `${convs.length} conversation${convs.length === 1 ? "" : "s"}` : ""}</span>
          <Button size="sm" data-testid="new-chat" onClick={() => setSheet(true)}>
            <Icon name="plus" size={18} /> New chat
          </Button>
        </div>
      )}
      {!sel && convs && convs.length === 0 && (
        <EmptyState icon="chat" title="No chats yet">
          Tap <strong>New chat</strong> and pick someone from your contacts or enter their phone number or @username.
        </EmptyState>
      )}
      <ul className="conv-list" data-testid="conversations" hidden={!!sel}>
        {sorted.map((c) => (
          <ConvRow key={c.conversation_id} c={c} me={me} last={lastOf(c.conversation_id)} onSelect={onSelect} reload={reload} />
        ))}
      </ul>
      <NewChat
        open={sheet}
        onClose={() => setSheet(false)}
        onStarted={(id) => {
          setSheet(false);
          void reload();
          onSelect(id);
        }}
      />
      {sel && <Conversation sel={sel} conv={selConv} me={me} msgs={all.filter((x) => x.conversation_id === sel)} reload={reload} />}
      {err && !sel && (
        <p role="alert" className="notice error" data-testid="list-error">
          {err}
        </p>
      )}
    </section>
  );
}
