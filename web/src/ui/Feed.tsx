import { useCallback, useEffect, useState } from "react";
import { api } from "../core/api.js";
import { gatedWrite, PromptCancelled } from "../core/gated.js";
import { contentInputs } from "../core/payload.js";
import { loadState } from "../core/state.js";
import { jcsHash } from "../core/wasm.js";

// Status of a gated write: nothing is shown as posted until the server
// accepted the BAV-verified assertion.
type Status = { kind: "idle" } | { kind: "awaiting" } | { kind: "error"; msg: string };

function describe(e: any): string {
  if (e instanceof PromptCancelled) return "Verification cancelled — nothing was sent; your draft is kept.";
  return e?.code ?? e?.message ?? String(e);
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
      setStatus({ kind: "error", msg: describe(e) });
      return false;
    }
  };
  return { status, run };
}

function StatusLine({ s, id }: { s: Status; id: string }) {
  if (s.kind === "awaiting") return <span className="awaiting" data-testid={`${id}-awaiting`}>Awaiting verification…</span>;
  if (s.kind === "error") return <span className="error" data-testid={`${id}-error`}>{s.msg}</span>;
  return null;
}

function Reactions({ type, id }: { type: "post" | "comment"; id: string }) {
  const [c, setC] = useState<{ total: number; my_reaction: string | null }>({ total: 0, my_reaction: null });
  const load = useCallback(() => {
    api("GET", `/v1/reactions?target_id=${id}`).then(setC).catch(() => {});
  }, [id]);
  useEffect(load, [load]);
  const g = useGated(load);
  const next = c.my_reaction ? null : "LIKE";
  return (
    <span className="reactions">
      <button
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
        {c.my_reaction ? "Unlike" : "Like"}
      </button>
      <span data-testid={`reactions-${id}`}>{c.total}</span> <StatusLine s={g.status} id={`react-${id}`} />
    </span>
  );
}

function PostCard({ post, reload }: { post: any; reload: () => void }) {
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
  return (
    <article data-testid="post" data-post-id={pid}>
      <p data-testid="post-text">{post.text}</p>
      <small>
        v{post.version} · {post.biometric_verified ? "✔ verified" : ""} · {post.created_at}
      </small>
      <div>
        <Reactions type="post" id={pid} />
        {editing === null ? (
          <button data-testid="edit" onClick={() => setEditing(post.text)}>Edit</button>
        ) : (
          <form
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
            <input data-testid="edit-text" value={editing} onChange={(e) => setEditing(e.target.value)} />
            <button data-testid="save-edit">Save</button>
          </form>
        )}
        <StatusLine s={eg.status} id="edit" />
      </div>
      <ul>
        {comments.map((c) => (
          <li key={c.comment_id} data-testid="comment">
            <span data-testid="comment-text">{c.text}</span> <Reactions type="comment" id={c.comment_id} />
          </li>
        ))}
      </ul>
      <form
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
        <input data-testid="comment-draft" placeholder="Comment" value={draft} onChange={(e) => setDraft(e.target.value)} />
        <button data-testid="comment-submit">Comment</button>
        <StatusLine s={cg.status} id="comment" />
      </form>
    </article>
  );
}

export function Feed() {
  const me = loadState().userId!;
  const [posts, setPosts] = useState<any[]>([]);
  const [draft, setDraft] = useState(() => sessionStorage.getItem("pulse.draft") ?? "");
  const load = useCallback(() => {
    api("GET", `/v1/users/${me}/posts`).then((r) => setPosts(r.posts)).catch(() => {});
  }, [me]);
  useEffect(load, [load]);
  useEffect(() => sessionStorage.setItem("pulse.draft", draft), [draft]);
  const pg = useGated(load);
  return (
    <section>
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
        <textarea data-testid="post-draft" placeholder="What's new?" value={draft} onChange={(e) => setDraft(e.target.value)} />
        <button data-testid="post-submit" disabled={!draft || pg.status.kind === "awaiting"}>Post</button>
        <StatusLine s={pg.status} id="post" />
      </form>
      <div data-testid="feed">
        {posts.map((p) => (
          <PostCard key={p.post_id + ":" + p.version} post={p} reload={load} />
        ))}
      </div>
    </section>
  );
}
