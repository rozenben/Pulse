// Security settings (§5.6.7, §5.6.8, §6.10, §14.2): devices with a veto
// alert for pending/held devices, the quick-send (grace) policy, and the
// Verified activity list built from local evidence tuples.
import { useEffect, useState } from "react";
import { api, ApiError } from "../core/api.js";
import { displayNameError } from "../core/enroll.js";
import { PromptCancelled, signAssertion } from "../core/gated.js";
import * as m from "../core/messaging.js";
import { loadState } from "../core/state.js";
import { jcsHash } from "../core/wasm.js";
import { Badge, BadgeLegend } from "./Badge.js";
import { Button, Card } from "./components.js";
import { Icon } from "./icons.js";
import { nameOf, usePerson, forgetProfile } from "./people.js";
import { getTheme, setTheme, Theme } from "./theme.js";

const TONE: Record<string, string> = {
  ACTIVE: "success", PROBATION: "brand", PENDING: "warn", HOLD: "warn", FROZEN: "danger", INVALIDATED: "danger", REVOKED: "danger",
};

function errText(e: unknown): string {
  if (e instanceof ApiError) return e.code;
  if (e instanceof PromptCancelled) return "Biometric verification cancelled";
  return String((e as Error)?.message ?? e);
}

interface Device {
  id: string;
  kind: string;
  platform: string;
  name?: string;
  role?: string;
  status?: string;
  credential_id?: string;
  current?: boolean;
  revoked?: boolean;
  onboarding_id?: string;
}

function Devices() {
  const [devs, setDevs] = useState<Device[]>([]);
  const [msg, setMsg] = useState<string>();
  const load = () => api<{ devices: Device[] }>("GET", "/v1/devices").then((r) => setDevs(r.devices), (e) => setMsg(errText(e)));
  useEffect(() => void load(), []);
  const veto = async (d: Device) => {
    setMsg(undefined);
    try {
      // "This wasn't me": an ASK signature only (INV-16).
      const id = d.onboarding_id ?? d.credential_id ?? d.id;
      const ch = await jcsHash({ onboarding_id: id });
      const env = await signAssertion("ONBOARDING_VETO", { type: "user", id: loadState().userId! } as any, ch);
      await api("POST", `/v1/onboarding/${id}/veto`, { action_assertion: env });
      setMsg("Vetoed");
      await load();
    } catch (e) {
      setMsg(errText(e));
    }
  };
  return (
    <section>
      <h3>Devices</h3>
      <ul data-testid="devices" className="settings-list">
        {devs.map((d) => {
          const st = d.status ?? (d.revoked ? "REVOKED" : "");
          return (
            <li key={d.id} className="person-row" data-testid="device" data-device-id={d.id} data-status={d.status ?? ""}>
              <span className="dev-ic"><Icon name="device" size={20} /></span>
              <div className="grow person-name">
                <div className="conv-name">
                  {d.name ?? d.platform}
                  {d.current ? " (this browser)" : ""}
                </div>
                <div className="xs muted">
                  {d.platform} · {d.role ?? d.kind}
                </div>
              </div>
              {st && (
                <span className={`badge ${TONE[st] ?? ""}`} data-testid="device-status">
                  {st}
                </span>
              )}
              {(d.status === "PENDING" || d.status === "HOLD") && (
                <button className="btn sm danger" data-testid="veto" onClick={() => veto(d)}>
                  <Icon name="warning" size={14} /> This wasn't me — veto
                </button>
              )}
            </li>
          );
        })}
      </ul>
      {msg && <p data-testid="devices-msg">{msg}</p>}
    </section>
  );
}

function QuickSend() {
  const [convs, setConvs] = useState<m.Conversation[]>([]);
  const [scope, setScope] = useState("default");
  const [mode, setMode] = useState<m.QuickMode>("default");
  const [x, setX] = useState(60);
  const [y, setY] = useState(5);
  const [msg, setMsg] = useState<string>();
  useEffect(() => void m.conversations().then((c) => setConvs(c.filter((v) => v.kind === "DIRECT")), () => undefined), []);
  // Show what is actually signed for the selected scope (it used to reset to Default on every visit).
  useEffect(() => {
    let live = true;
    void m.getQuickSend(scope).then(
      (q) => {
        if (!live) return;
        setMode(q.mode);
        setX(q.x);
        setY(q.y);
      },
      () => undefined,
    );
    return () => {
      live = false;
    };
  }, [scope]);
  const save = async () => {
    setMsg(undefined);
    try {
      const head = scope === "default" ? convs[0]?.conversation_id : scope;
      if (!head) throw new Error("start a chat first");
      await m.setQuickSend(scope, head, mode, x, y);
      setMsg("Saved (signed)");
    } catch (e) {
      setMsg(errText(e));
    }
  };
  return (
    <section>
      <h3>Quick send (incoming grace)</h3>
      <label>
        Applies to{" "}
        <select data-testid="qs-scope" value={scope} onChange={(e) => setScope(e.target.value)}>
          <option value="default">All chats (default)</option>
          {convs.map((c) => (
            <ScopeOption key={c.conversation_id} c={c} />
          ))}
        </select>
      </label>
      <fieldset>
        {(["off", "default", "custom"] as const).map((v) => (
          <label key={v}>
            <input type="radio" name="qs" data-testid={`qs-${v}`} checked={mode === v} onChange={() => setMode(v)} />{" "}
            {v === "off" ? "Off — require verification for every message" : v === "default" ? "Default (60 s, 5 messages)" : "Custom"}
          </label>
        ))}
        {mode === "custom" && (
          <>
            <input data-testid="qs-x" type="number" min={15} max={120} value={x} onChange={(e) => setX(+e.target.value)} /> s
            <input data-testid="qs-y" type="number" min={1} max={10} value={y} onChange={(e) => setY(+e.target.value)} /> messages
          </>
        )}
      </fieldset>
      <Button size="sm" data-testid="qs-save" onClick={save}>
        Save (biometric)
      </Button>
      {msg && <p data-testid="qs-msg">{msg}</p>}
    </section>
  );
}

function Activity() {
  const [list, setList] = useState<m.ChatMessage[]>([]);
  const [reports, setReports] = useState<m.DropReport[]>([]);
  useEffect(() => {
    void m.allMessages().then((l) => setList(l.sort((a, b) => b.client_ts - a.client_ts)));
    void m.reports().then(setReports);
  }, []);
  return (
    <section>
      <h3>Verified activity</h3>
      <ul data-testid="activity">
        {list.map((x) => (
          <li key={x.message_id} data-testid="activity-item" data-badge={x.badge}>
            {new Date(x.client_ts).toISOString()} · {x.dir === "out" ? "sent" : "received"} · {x.conversation_id} ·{" "}
            <code>{x.digest.slice(0, 19)}…</code> <Badge state={x.badge} />
          </li>
        ))}
      </ul>
      <details className="small">
        <summary>What do the icons mean?</summary>
        <BadgeLegend />
      </details>
      <h3>Dropped (failed verification)</h3>
      <ul data-testid="reports">
        {reports.map((r) => (
          <li key={r.message_id} data-testid="report">
            <Icon name="x" size={14} /> {r.code} · {r.message_id}
          </li>
        ))}
      </ul>
    </section>
  );
}

function ScopeOption({ c }: { c: m.Conversation }) {
  const me = loadState().userId;
  const p = usePerson(c.members.find((x) => x.user_id !== me)?.user_id);
  return <option value={c.conversation_id}>Chat with {nameOf(p, c.conversation_id)}</option>;
}

function Profile() {
  const [me, setMe] = useState<{ username: string; display_name: string; phone?: string } | null>(null);
  const [name, setName] = useState("");
  const [msg, setMsg] = useState<string>();
  useEffect(() => void api("GET", "/v1/me").then((r) => (setMe(r), setName(r.display_name)), (e) => setMsg(errText(e))), []);
  return (
    <section>
      <h3>Profile</h3>
      <form
        className="stack"
        onSubmit={async (e) => {
          e.preventDefault();
          try {
            const r = await api("PATCH", "/v1/me", { display_name: name });
            forgetProfile(loadState().userId!);
            setMe((x) => x && { ...x, display_name: r.display_name, username: r.username ?? x.username });
            setMsg("Saved");
          } catch (err) {
            setMsg(errText(err));
          }
        }}
      >
        {me && (
          <div className="row" style={{ alignItems: "center", gap: "var(--s-2)" }}>
            <p className="small muted" data-testid="profile-handle" style={{ margin: 0 }}>
              <bdi dir="ltr" data-testid="profile-username">@{me.username}</bdi>
              {me.phone ? ` · ${me.phone}` : ""}
            </p>
            <Button type="button" size="sm" variant="ghost" data-testid="copy-username" aria-label="Copy username"
              onClick={() => {
                const t = "@" + me.username;
                (navigator.clipboard?.writeText(t) ?? Promise.reject()).then(() => setMsg("Username copied"), () => setMsg(t));
              }}>Copy</Button>
          </div>
        )}
        <label className="field" htmlFor="display-name">Display name</label>
        <div className="row">
          <input id="display-name" className="grow" data-testid="profile-name" dir="auto" maxLength={80} value={name} onChange={(e) => setName(e.target.value)} />
          <Button size="sm" data-testid="profile-save" disabled={!!displayNameError(name) || name === me?.display_name}>Save</Button>
        </div>
        {msg && <p className="xs muted" data-testid="profile-msg">{msg}</p>}
      </form>
    </section>
  );
}

function Appearance() {
  const [t, setT] = useState<Theme>(getTheme());
  return (
    <section>
      <h3>Appearance</h3>
      <div className="segmented" role="radiogroup" aria-label="Theme">
        {(["system", "light", "dark"] as const).map((v) => (
          <button
            key={v}
            type="button"
            role="radio"
            aria-checked={t === v}
            data-testid={`theme-${v}`}
            className={t === v ? "on" : ""}
            onClick={() => (setTheme(v), setT(v))}
          >
            {v === "light" ? <Icon name="sun" size={16} /> : v === "dark" ? <Icon name="moon" size={16} /> : <Icon name="device" size={16} />}
            {v === "system" ? "System" : v === "light" ? "Light" : "Dark"}
          </button>
        ))}
      </div>
    </section>
  );
}

/** "Install Pulse": add the web app to the home screen (PWA, opens full-screen). */
function InstallHint() {
  const ua = navigator.userAgent;
  const ios = /iPhone|iPad|iPod/.test(ua) || (/Macintosh/.test(ua) && navigator.maxTouchPoints > 1);
  const android = /Android/.test(ua);
  const installed = typeof matchMedia === "function" && matchMedia("(display-mode: standalone)").matches;
  return (
    <section data-testid="install-hint" data-platform={ios ? "ios" : android ? "android" : "other"}>
      <h3>Install Pulse</h3>
      {installed ? (
        <p className="small muted" data-testid="install-installed">Pulse is installed on this device and opens full-screen from its icon.</p>
      ) : (
        <>
          <p className="small muted">Add Pulse to your home screen so it opens full-screen with its own icon, like an app.</p>
          <ul className="small">
            <li style={ios ? { fontWeight: 600 } : undefined}><strong>iPhone / iPad (Safari):</strong> tap Share, then <em>Add to Home Screen</em>.</li>
            <li style={android ? { fontWeight: 600 } : undefined}><strong>Android (Chrome):</strong> open the browser menu (⋮), then <em>Install app</em> (or <em>Add to Home screen</em>).</li>
            <li><strong>Desktop (Chrome / Edge):</strong> click the install icon in the address bar.</li>
          </ul>
        </>
      )}
    </section>
  );
}

export function Settings({ onForget }: { onForget?: () => void }) {
  return (
    <div data-testid="settings" className="settings">
      <Card><Profile /></Card>
      <Card><Devices /></Card>
      <Card><QuickSend /></Card>
      <Card><Activity /></Card>
      <Card><Appearance /></Card>
      <Card><InstallHint /></Card>
      {onForget && (
        <Card>
          <h3>Sign out</h3>
          <p className="small muted">Signs this browser out and deletes its passkey link, keys and local message history.</p>
          <button className="btn danger" data-testid="reset" onClick={onForget}>
            <Icon name="logout" size={16} /> Sign out &amp; forget this browser
          </button>
        </Card>
      )}
    </div>
  );
}
