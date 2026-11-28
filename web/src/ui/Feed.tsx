import { useCallback, useEffect, useState } from "react";
import { api } from "../core/api.js";
import { gatedWrite, PromptCancelled } from "../core/gated.js";
import { contentInputs } from "../core/payload.js";
import { loadState } from "../core/state.js";
import { jcsHash } from "../core/wasm.js";
import { Avatar, BiometricPrompt, Button, Card, EmptyState, Pill, friendlyError, relTime } from "./components.js";
import { Icon } from "./icons.js";
import { nameOf, usePerson } from "./people.js";

// Status of a gated write: nothing is shown as posted until the server
// accepted the BAV-verified assertion.
type Status = { kind: "idle" } | { kind: "awaiting" } | { kind: "error"; code: string; msg: string };

function describe(e: any): { code: string; msg: string } {
  if (e instanceof PromptCancelled) return { code: "Verification cancelled", msg: "Nothing was sent; your draft is kept." };
  const code = e?.code ?? e?.message ?? String(e);
  const f = friendlyError(e);
  return { code, msg: f === code ? "" : f.replace(` (${code})`, "") };
}

function useGated(after: () => void) {
  const [status, setStatus] = useState<Status>({ kind: "idle" });
  const run = async (f: () => Promise<unknown>): Promise<boolean> => {
    setStatus({ kind: "awaiting" });
    try {
      await f();
      setStatus({ kind: "idle" });
      after();
      return true;
    } catch (e) {
      setStatus({ kind: "error", ...describe(e) });
      return false;
    }
  };
  return { status, run };
}

function StatusLine({ s, id }: { s: Status; id: string }) {
  if (s.kind === "awaiting") return <BiometricPrompt testid={`${id}-awaiting`} />;
  if (s.kind === "error")
    return (
      <div className="notice error" role="alert">
        <strong data-testid={`${id}-error`}>{s.code}</strong>
        {s.msg && <span>{s.msg}</span>}
      </div>
    );
  return null;
}

function Reactions({ type, id, sm }: { type: "post" | "comment"; id: string; sm?: boolean }) {
  const [c, setC] = useState<{ total: number; my_reaction: string | null }>({ total: 0, my_reaction: null });
  const load = useCallback(() => {
    api("GET", `/v1/reactions?target_id=${id}`).then(setC).catch(() => {});
  }, [id]);
  useEffect(load, [load]);
  const g = useGated(load);
  const next = c.my_reaction ? null : "LIKE";
  return (
    <>
      <Button
        variant="ghost"
        size={sm ? "sm" : "md"}
        className={c.my_reaction ? "liked" : ""}
        aria-pressed={!!c.my_reaction}
        data-testid={`react-${id}`}
        onClick={() =>
          g.run(async () =>
            gatedWrite("POST", "/v1/reactions", "REACTION_SET", { type, id }, await jcsHash(contentInputs.reaction(next)), {
              target_id: id,
              reaction: next,
            }),
          )
        }
      >
        <Icon name="heart" size={18} className={c.my_reaction ? "filled" : ""} />
        <span>{c.my_reaction ? "Liked" : "Like"}</span> <span className="count" data-testid={`reactions-${id}`}>{c.total}</span>
      </Button>
      {g.status.kind !== "idle" && (
        <div style={{ flexBasis: "100%" }}>
          <StatusLine s={g.status} id={`react-${id}`} />
        </div>
      )}
    </>
  );
}

function Verified() {
  return (
    <Pill tone="success" title="Signed with a biometric on the author's device and verified by the server">
      <Icon name="shield" size={12} /> verified
    </Pill>
  );
}

function CommentAvatar({ id }: { id?: string }) {
  const p = usePerson(id);
  return <Avatar name={p ? p.display_name || p.username : "?"} id={id} size={28} />;
}

function MeAvatar({ id }: { id: string }) {
  const p = usePerson(id);
  return <Avatar name={p ? p.display_name || p.username : "?"} id={id} />;
}

function PostCard({ post, reload, me }: { post: any; reload: () => void; me: string }) {
  const [comments, setComments] = useState<any[]>([]);
  const [draft, setDraft] = useState("");
  const [editing, setEditing] = useState<string | null>(null);
  const loadComments = useCallback(() => {
    api("GET", `/v1/posts/${post.post_id}/comments`).then((r) => setComments(r.comments)).catch(() => {});
  }, [post.post_id]);
  useEffect(loadComments, [loadComments]);
  const cg = useGated(loadComments);
  const eg = useGated(reload);
  const pid = post.post_id as string;
  const author = post.author_id ?? me;
  const person = usePerson(author);
  const initialsFrom = person ? person.display_name || person.username : "?";
  const authorName = author === me ? `${nameOf(person, "You")} (you)` : nameOf(person, "Someone");
  return (
    <Card data-testid="post" data-post-id={pid}>
      <div className="post-head">
        <Avatar name={initialsFrom} id={author} />
        <div className="grow">
          <div className="name">{authorName}</div>
          <div className="row wrap xs muted">
            <span title={post.created_at}>{relTime(post.created_at)}</span>
            {post.version > 1 && <span>· edited (v{post.version})</span>}
            {post.biometric_verified && <Verified />}
          </div>
        </div>
      </div>
      <p className={`post-text ${editing === null ? "" : "muted"}`} data-testid="post-text">{post.text}</p>
      {editing !== null && (
        <form
          className="stack"
          style={{ marginBottom: "var(--s-3)" }}
          onSubmit={async (e) => {
            e.preventDefault();
            const text = editing;
            const ok = await eg.run(async () =>
              gatedWrite("PATCH", `/v1/posts/${pid}`, "POST_EDIT", { type: "post", id: pid },
                await jcsHash(contentInputs.postEdit(text, post.audience, post.version)),
                { base_version: post.version, text, media: [], audience: post.audience }),
            );
            if (ok) setEditing(null);
          }}
        >
          <textarea data-testid="edit-text" aria-label="Edit post" value={editing} onChange={(e) => setEditing(e.target.value)} />
          <div className="row">
            <Button data-testid="save-edit" disabled={eg.status.kind === "awaiting"}>Save</Button>
            <Button type="button" variant="ghost" onClick={() => setEditing(null)}>Cancel</Button>
          </div>
        </form>
      )}
      <StatusLine s={eg.status} id="edit" />
      <div className="post-actions">
        <Reactions type="post" id={pid} />
        <Button variant="ghost" onClick={() => document.getElementById(`c-${pid}`)?.focus()}>
          <Icon name="comment" size={18} /> <span>Comment</span> {comments.length > 0 && <span className="count">{comments.length}</span>}
        </Button>
        {editing === null && author === me && (
          <Button variant="ghost" data-testid="edit" onClick={() => setEditing(post.text)}><Icon name="edit" size={18} /> <span>Edit</span></Button>
        )}
      </div>
      <ul>
        {comments.map((c) => (
          <li key={c.comment_id} data-testid="comment" className="comment">
            <CommentAvatar id={c.author_id} />
            <div className="grow">
              <div className="bubble">
                <span data-testid="comment-text">{c.text}</span>
              </div>
              <div className="row wrap xs muted">
                <span>{relTime(c.created_at)}</span>
                <Reactions type="comment" id={c.comment_id} sm />
              </div>
            </div>
          </li>
        ))}
      </ul>
      <form
        className="comment-form"
        onSubmit={async (e) => {
          e.preventDefault();
          const text = draft;
          const ok = await cg.run(async () =>
            gatedWrite("POST", "/v1/comments", "COMMENT_CREATE", { type: "post", id: pid },
              await jcsHash(contentInputs.comment(text)), { post_id: pid, text, media: [] }),
          );
          if (ok) setDraft("");
        }}
      >
        <input id={`c-${pid}`} data-testid="comment-draft" aria-label="Write a comment" placeholder="Write a comment…" value={draft} onChange={(e) => setDraft(e.target.value)} />
        <Button data-testid="comment-submit" disabled={!draft.trim() || cg.status.kind === "awaiting"}>Send</Button>
      </form>
      <StatusLine s={cg.status} id="comment" />
    </Card>
  );
}

export function Feed() {
  const me = loadState().userId!;
  const [posts, setPosts] = useState<any[] | null>(null);
  const [draft, setDraft] = useState(() => sessionStorage.getItem("pulse.draft") ?? "");
  const load = useCallback(() => {
    Promise.all([
      api("GET", `/v1/users/${me}/posts`).then((r) => r.posts as any[]),
      api("GET", "/v1/feed?limit=50").then((r) => r.posts as any[]).catch(() => [] as any[]),
    ])
      .then(([mine, feed]) => {
        const byId = new Map<string, any>();
        for (const p of [...mine, ...feed]) byId.set(p.post_id, p);
        setPosts([...byId.values()].sort((a, b) => Date.parse(b.created_at) - Date.parse(a.created_at)));
      })
      .catch(() => setPosts((p) => p ?? []));
  }, [me]);
  useEffect(load, [load]);
  useEffect(() => sessionStorage.setItem("pulse.draft", draft), [draft]);
  const pg = useGated(load);
  return (
    <div data-testid="screen-feed">
      <Card className="composer">
        <form
          onSubmit={async (e) => {
            e.preventDefault();
            const text = draft;
            const ok = await pg.run(async () =>
              gatedWrite("POST", "/v1/posts", "POST_CREATE", { type: "timeline", id: me },
                await jcsHash(contentInputs.post(text, "PUBLIC")), { container_id: me, text, media: [], audience: "PUBLIC" }),
            );
            if (ok) setDraft("");
          }}
        >
          <div className="row" style={{ alignItems: "flex-start", marginTop: 0 }}>
            <MeAvatar id={me} />
            <textarea className="grow" data-testid="post-draft" aria-label="New post" placeholder="What's on your mind?" value={draft} onChange={(e) => setDraft(e.target.value)} />
          </div>
          <div className="row">
            <span className="xs muted row"><Icon name="fingerprint" size={14} /> You'll confirm with your fingerprint or face</span>
            <Button data-testid="post-submit" disabled={!draft || pg.status.kind === "awaiting"}>Post</Button>
          </div>
          <StatusLine s={pg.status} id="post" />
        </form>
      </Card>
      <div data-testid="feed">
        {posts && posts.length === 0 && (
          <EmptyState icon="feed" title="Nothing here yet">Share your first post — it'll be signed with your biometric.</EmptyState>
        )}
        {posts?.map((p) => (
          <PostCard key={p.post_id + ":" + p.version} post={p} reload={load} me={me} />
        ))}
      </div>
    </div>
  );
}
