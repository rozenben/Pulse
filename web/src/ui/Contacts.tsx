// Contacts (DESIGN Revision 3 §2.2a): a private, per-account address book.
// Searchable, grouped A–Z, with an "On Pulse" badge from exact-number
// discovery. Tapping a contact opens (or requests) a chat. Session-only.
import { useCallback, useEffect, useMemo, useState } from "react";
import { ApiError } from "../core/api.js";
import { Contact, contactEvents, listContacts, matchContacts } from "../core/contacts.js";
import { groupLetter } from "../core/contactsParse.js";
import * as m from "../core/messaging.js";
import { Avatar, Button, EmptyState, Spinner, friendlyError } from "./components.js";
import { ContactEditor } from "./ContactEditor.js";
import { Icon } from "./icons.js";
import { ImportContacts } from "./ImportContacts.js";
import { lookup, atHandle } from "./people.js";

/** Opens a chat with a contact: linked user, else an exact lookup. */
export async function chatWith(c: Contact): Promise<string> {
  let uid = c.linked_user_id ?? undefined;
  if (!uid) {
    const handle = c.username ? "@" + c.username : c.phone_e164 ?? ""; // sent to the server: no display isolates
    try {
      uid = (await lookup(handle)).user_id;
    } catch (e) {
      if ((e as ApiError)?.code === "NOT_FOUND") throw new Error(`${c.display_name} isn't on Pulse yet.`);
      throw e;
    }
  }
  return m.startDirect(uid);
}

function ContactRow({ c, onEdit, onMsg }: { c: Contact; onEdit: () => void; onMsg: (s: string) => void }) {
  const sub = [c.phone_e164, c.username ? atHandle(c.username) : null].filter(Boolean).join(" · ");
  return (
    <li className="contact-row" data-testid="contact-row" data-contact-id={c.contact_id} data-on-pulse={c.on_pulse ? "1" : "0"}>
      <button
        className="list-item contact-open"
        data-testid="contact-open"
        aria-label={`Message ${c.display_name}`}
        onClick={async () => {
          try {
            const id = await chatWith(c);
            location.hash = `#/chats/${encodeURIComponent(id)}`;
          } catch (e) {
            onMsg(e instanceof ApiError ? friendlyError(e) : String((e as Error).message ?? e));
          }
        }}
      >
        <Avatar name={c.display_name} id={c.linked_user_id ?? c.contact_id} size={40} />
        <span className="conv-body">
          <span className="conv-top">
            <span className="conv-name" data-testid="contact-display-name">{c.display_name}</span>
            {c.on_pulse && <span className="badge brand" data-testid="on-pulse">On Pulse</span>}
            {c.blocked && <span className="badge danger">Blocked</span>}
          </span>
          <span className="xs muted contact-sub">{sub}</span>
        </span>
      </button>
      <Button size="sm" variant="ghost" data-testid="contact-edit" aria-label={`Edit ${c.display_name}`} onClick={onEdit}>
        <Icon name="edit" size={16} />
      </Button>
    </li>
  );
}

export function Contacts() {
  const [list, setList] = useState<Contact[] | null>(null);
  const [q, setQ] = useState("");
  const [editing, setEditing] = useState<Contact | "new" | null>(null);
  const [importing, setImporting] = useState(false);
  const [msg, setMsg] = useState<string>();

  const reload = useCallback(async () => {
    try {
      setList(await listContacts());
    } catch (e) {
      setMsg(friendlyError(e));
    }
  }, []);
  useEffect(() => {
    void reload();
    const f = () => void reload();
    contactEvents.addEventListener("change", f);
    return () => contactEvents.removeEventListener("change", f);
  }, [reload]);

  const shown = useMemo(() => {
    const l = q.trim() ? matchContacts(list ?? [], q) : list ?? [];
    return [...l].sort((a, b) => a.display_name.localeCompare(b.display_name, undefined, { sensitivity: "base" }));
  }, [list, q]);
  const groups = useMemo(() => {
    const g = new Map<string, Contact[]>();
    for (const c of shown) {
      const k = groupLetter(c.display_name);
      g.set(k, [...(g.get(k) ?? []), c]);
    }
    return [...g.entries()].sort(([a], [b]) => (a === "#" ? 1 : b === "#" ? -1 : a.localeCompare(b)));
  }, [shown]);
  const onPulse = (list ?? []).filter((c) => c.on_pulse).length;

  return (
    <div data-testid="screen-contacts" className="contacts">
      <div className="list-head">
        <span className="small muted" data-testid="contacts-count">
          {list ? `${list.length} contact${list.length === 1 ? "" : "s"}${onPulse ? ` · ${onPulse} on Pulse` : ""}` : ""}
        </span>
        <span className="row">
          <Button size="sm" variant="secondary" data-testid="import-contacts" onClick={() => setImporting(true)}>
            <Icon name="upload" size={16} /> Import
          </Button>
          <Button size="sm" data-testid="add-contact" onClick={() => setEditing("new")}>
            <Icon name="user-plus" size={16} /> Add
          </Button>
        </span>
      </div>
      {list && list.length > 0 && (
        <input
          className="contact-search"
          type="search"
          data-testid="contact-search"
          aria-label="Search contacts"
          placeholder="Search name, number or @username"
          value={q}
          onChange={(e) => setQ(e.target.value)}
        />
      )}
      {msg && (
        <p className="notice info" role="status" data-testid="contact-msg" onClick={() => setMsg(undefined)}>
          {msg}
        </p>
      )}
      {!list && <Spinner label="Loading contacts" />}
      {list && list.length === 0 && (
        <EmptyState icon="contacts" title="No contacts yet">
          <p>
            Add people by phone number or @username, or <strong>Import</strong> them: on Android Chrome pick them straight from your phone;
            anywhere else export your address book as a <strong>.vcf</strong> (vCard) or <strong>.csv</strong> file and choose it here.
          </p>
          <p>We only tell you which of them are on Pulse. Your contacts stay private and nobody is notified.</p>
        </EmptyState>
      )}
      {list && list.length > 0 && shown.length === 0 && <p className="small muted" data-testid="contacts-no-match">No contacts match “{q}”.</p>}
      <div data-testid="contacts">
        {groups.map(([letter, cs]) => (
          <section key={letter} className="contact-group" aria-label={letter}>
            <h4 className="contact-letter" data-testid="contact-letter">{letter}</h4>
            <ul>
              {cs.map((c) => (
                <ContactRow key={c.contact_id} c={c} onEdit={() => setEditing(c)} onMsg={setMsg} />
              ))}
            </ul>
          </section>
        ))}
      </div>
      <ContactEditor
        open={editing !== null}
        contact={editing && editing !== "new" ? editing : undefined}
        onClose={() => setEditing(null)}
      />
      <ImportContacts open={importing} onClose={() => setImporting(false)} />
    </div>
  );
}
