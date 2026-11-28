// Friends: a private, device-local list of people the user saved after an
// exact lookup by phone number or @username. DESIGN Revision 3 removed the
// server-side social graph (friend requests, follows); the next milestone
// turns this screen into Contacts. All operations are session-only (§2.3).
import { useState } from "react";
import { ApiError } from "../core/api.js";
import * as m from "../core/messaging.js";
import { Avatar, Button, Card, EmptyState, friendlyError } from "./components.js";
import { Icon } from "./icons.js";
import { lookup, nameOf, Person, usePerson } from "./people.js";

const KEY = "pulse.friends.v1";

function loadSaved(): string[] {
  try {
    const v = JSON.parse(localStorage.getItem(KEY) ?? "[]");
    return Array.isArray(v) ? v.filter((x) => typeof x === "string") : [];
  } catch {
    return [];
  }
}

function store(list: string[]) {
  localStorage.setItem(KEY, JSON.stringify(list));
}

function PersonRow({ id, remove, setMsg }: { id: string; remove: () => void; setMsg: (s: string) => void }) {
  const p = usePerson(id);
  return (
    <li className="person-row" data-testid="friend-row" data-user-id={id}>
      <Avatar name={p ? p.display_name || p.username : "?"} id={id} size={40} />
      <div className="grow person-name">
        <div className="conv-name" data-testid="person-name">{nameOf(p, "Unknown")}</div>
        {p && <div className="xs muted">@{p.username}</div>}
      </div>
      <div className="row person-actions">
        <Button
          size="sm"
          variant="ghost"
          data-testid="message-friend"
          aria-label="Message"
          onClick={async () => {
            try {
              const c = await m.startDirect(id);
              location.hash = `#/chats/${encodeURIComponent(c)}`;
            } catch (e) {
              setMsg(friendlyError(e));
            }
          }}
        >
          <Icon name="chat" size={16} />
        </Button>
        <Button size="sm" variant="secondary" data-testid="remove-friend" aria-label="Remove" onClick={remove}>
          <Icon name="x" size={16} />
        </Button>
      </div>
    </li>
  );
}

export function Friends() {
  const [saved, setSaved] = useState<string[]>(loadSaved);
  const [q, setQ] = useState("");
  const [found, setFound] = useState<Person | null>(null);
  const [msg, setMsg] = useState<string>();
  const [busy, setBusy] = useState(false);
  const update = (list: string[]) => {
    store(list);
    setSaved(list);
  };
  const find = async () => {
    setBusy(true);
    setMsg(undefined);
    try {
      setFound(await lookup(q));
    } catch (e) {
      setMsg((e as ApiError)?.code === "NOT_FOUND" ? "No one on Pulse has that phone number or username." : friendlyError(e));
    } finally {
      setBusy(false);
    }
  };
  return (
    <div data-testid="screen-friends">
      <Card>
        <h3>Add a friend</h3>
        <form
          className="row"
          onSubmit={(e) => {
            e.preventDefault();
            void find();
          }}
        >
          <input
            className="grow"
            data-testid="friend-handle"
            aria-label="Phone number or username"
            placeholder="Phone number or @username"
            autoCapitalize="none"
            value={q}
            onChange={(e) => {
              setQ(e.target.value);
              setFound(null);
            }}
          />
          <Button data-testid="friend-find" disabled={busy || !q.trim()} aria-label="Find">
            <Icon name="search" size={18} />
          </Button>
        </form>
        {found && (
          <div className="person-row found" data-testid="friend-found" data-user-id={found.user_id}>
            <Avatar name={found.display_name || found.username} id={found.user_id} />
            <div className="grow person-name">
              <div className="conv-name">{found.display_name}</div>
              <div className="xs muted">@{found.username}</div>
            </div>
            <div className="row person-actions">
              {saved.includes(found.user_id) ? (
                <span className="badge success">Saved</span>
              ) : (
                <Button size="sm" data-testid="add-friend" onClick={() => {
                  update([...saved, found.user_id]);
                  setMsg("Saved");
                }}>
                  <Icon name="user-plus" size={16} /> Add
                </Button>
              )}
            </div>
          </div>
        )}
        {msg && <p className="notice info" role="status" data-testid="friend-msg">{msg}</p>}
      </Card>
      {saved.length > 0 ? (
        <Card>
          <h3>
            Friends <span className="muted small">{saved.length}</span>
          </h3>
          <ul data-testid="friends">
            {saved.map((id) => (
              <PersonRow key={id} id={id} setMsg={setMsg} remove={() => update(saved.filter((x) => x !== id))} />
            ))}
          </ul>
        </Card>
      ) : (
        <EmptyState icon="friends" title="No friends yet">Add someone above with their phone number or @username.</EmptyState>
      )}
    </div>
  );
}
