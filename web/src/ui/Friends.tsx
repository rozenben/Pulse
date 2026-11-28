// Friends: friends list, incoming/outgoing requests, add by phone number or
// @username (exact lookup), follow/unfollow. All session-only (§2.3).
import { useCallback, useEffect, useState } from "react";
import { api, ApiError } from "../core/api.js";
import * as m from "../core/messaging.js";
import { Avatar, Button, Card, EmptyState, friendlyError } from "./components.js";
import { Icon } from "./icons.js";
import { lookup, nameOf, Person, usePerson } from "./people.js";

interface Graph {
  friends: string[];
  incoming: string[];
  outgoing: string[];
  following: string[];
}

function PersonRow({ id, kind, g, reload, setMsg }: { id: string; kind: "friend" | "incoming" | "outgoing"; g: Graph; reload: () => void; setMsg: (s: string) => void }) {
  const p = usePerson(id);
  const following = g.following.includes(id);
  const act = (f: () => Promise<unknown>, ok?: string) => async () => {
    try {
      await f();
      if (ok) setMsg(ok);
    } catch (e) {
      setMsg(friendlyError(e));
    }
    reload();
  };
  return (
    <li className="person-row" data-testid={`${kind}-row`} data-user-id={id}>
      <Avatar name={p ? p.display_name || p.username : "?"} id={id} size={40} />
      <div className="grow person-name">
        <div className="conv-name" data-testid="person-name">{nameOf(p, "Unknown")}</div>
        {p && <div className="xs muted">@{p.username}</div>}
      </div>
      <div className="row person-actions">
        {kind === "incoming" && (
          <>
            <Button size="sm" data-testid="accept-friend" onClick={act(() => api("POST", `/v1/friends/requests/${id}/accept`), "Friend request accepted")}>
              <Icon name="check" size={16} /> Accept
            </Button>
            <Button size="sm" variant="secondary" data-testid="decline-friend" aria-label="Decline" onClick={act(() => api("POST", `/v1/friends/requests/${id}/decline`))}>
              <Icon name="x" size={16} />
            </Button>
          </>
        )}
        {kind === "outgoing" && <span className="badge">Pending</span>}
        {kind === "friend" && (
          <>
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
            <Button
              size="sm"
              variant={following ? "secondary" : "primary"}
              data-testid={following ? "unfollow" : "follow"}
              aria-pressed={following}
              onClick={act(() => (following ? api("DELETE", `/v1/follows/${id}`) : api("POST", "/v1/follows", { followee_id: id })))}
            >
              {following ? "Following" : "Follow"}
            </Button>
          </>
        )}
      </div>
    </li>
  );
}

function AddFriend({ g, reload }: { g: Graph; reload: () => void }) {
  const [q, setQ] = useState("");
  const [found, setFound] = useState<Person | null>(null);
  const [msg, setMsg] = useState<string>();
  const [busy, setBusy] = useState(false);
  const run = async (f: () => Promise<void>) => {
    setBusy(true);
    setMsg(undefined);
    try {
      await f();
    } catch (e) {
      setMsg((e as ApiError)?.code === "NOT_FOUND" ? "No one on Pulse has that phone number or username." : friendlyError(e));
    } finally {
      setBusy(false);
    }
  };
  const following = found ? g.following.includes(found.user_id) : false;
  return (
    <Card>
      <h3>Add a friend</h3>
      <form
        className="row"
        onSubmit={(e) => {
          e.preventDefault();
          void run(async () => setFound(await lookup(q)));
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
            {g.friends.includes(found.user_id) ? (
              <span className="badge success">Friends</span>
            ) : g.outgoing.includes(found.user_id) ? (
              <span className="badge">Requested</span>
            ) : (
              <Button size="sm" data-testid="add-friend" disabled={busy} onClick={() => run(async () => {
                await api("POST", "/v1/friends/requests", { user_id: found.user_id });
                setMsg("Friend request sent");
                reload();
              })}>
                <Icon name="user-plus" size={16} /> Add
              </Button>
            )}
            <Button size="sm" variant="secondary" data-testid={following ? "unfollow-found" : "follow-found"} disabled={busy} onClick={() => run(async () => {
              if (following) await api("DELETE", `/v1/follows/${found.user_id}`);
              else await api("POST", "/v1/follows", { followee_id: found.user_id });
              reload();
            })}>
              {following ? "Following" : "Follow"}
            </Button>
          </div>
        </div>
      )}
      {msg && <p className="notice info" role="status" data-testid="friend-msg">{msg}</p>}
    </Card>
  );
}

export function Friends() {
  const [g, setG] = useState<Graph | null>(null);
  const [msg, setMsg] = useState<string>();
  const reload = useCallback(async () => {
    try {
      const [f, fo] = await Promise.all([api<Omit<Graph, "following">>("GET", "/v1/friends"), api<{ following: string[] }>("GET", "/v1/follows")]);
      setG({ ...f, following: fo.following ?? [] });
    } catch (e) {
      setMsg(friendlyError(e));
    }
  }, []);
  useEffect(() => {
    void reload();
    const t = setInterval(reload, 5000);
    return () => clearInterval(t);
  }, [reload]);
  const graph = g ?? { friends: [], incoming: [], outgoing: [], following: [] };
  const section = (title: string, list: string[], kind: "friend" | "incoming" | "outgoing", testid: string) =>
    list.length > 0 && (
      <Card>
        <h3>
          {title} <span className="muted small">{list.length}</span>
        </h3>
        <ul data-testid={testid}>
          {list.map((id) => (
            <PersonRow key={id} id={id} kind={kind} g={graph} reload={reload} setMsg={setMsg} />
          ))}
        </ul>
      </Card>
    );
  return (
    <div data-testid="screen-friends">
      <AddFriend g={graph} reload={reload} />
      {msg && <p className="notice info" role="status">{msg}</p>}
      {section("Requests", graph.incoming, "incoming", "incoming")}
      {section("Friends", graph.friends, "friend", "friends")}
      {section("Sent requests", graph.outgoing, "outgoing", "outgoing")}
      {g && graph.friends.length + graph.incoming.length + graph.outgoing.length === 0 && (
        <EmptyState icon="friends" title="No friends yet">Add someone above with their phone number or @username.</EmptyState>
      )}
    </div>
  );
}
