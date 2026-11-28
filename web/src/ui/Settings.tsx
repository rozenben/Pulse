// Security settings (§5.6.7, §5.6.8, §6.10, §14.2): devices with a veto
// alert for pending/held devices, the quick-send (grace) policy, and the
// Verified activity list built from local evidence tuples.
import { useEffect, useState } from "react";
import { api, ApiError } from "../core/api.js";
import { PromptCancelled, signAssertion } from "../core/gated.js";
import * as m from "../core/messaging.js";
import { loadState } from "../core/state.js";
import { jcsHash } from "../core/wasm.js";
import { Badge } from "./Badge.js";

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
      <ul data-testid="devices">
        {devs.map((d) => (
          <li key={d.id} data-testid="device" data-device-id={d.id} data-status={d.status ?? ""}>
            {d.name ?? d.platform} · {d.role} · {d.status ?? (d.revoked ? "REVOKED" : "")}
            {d.current ? " (this browser)" : ""}
            {(d.status === "PENDING" || d.status === "HOLD") && (
              <button data-testid="veto" onClick={() => veto(d)}>
                ⚠ This wasn't me — veto
              </button>
            )}
          </li>
        ))}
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
            <option key={c.conversation_id} value={c.conversation_id}>
              {c.conversation_id}
            </option>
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
      <button data-testid="qs-save" onClick={save}>
        Save (biometric)
      </button>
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
      <h3>Dropped (failed verification)</h3>
      <ul data-testid="reports">
        {reports.map((r) => (
          <li key={r.message_id} data-testid="report">
            ✖ {r.code} · {r.message_id}
          </li>
        ))}
      </ul>
    </section>
  );
}

export function Settings({ onForget }: { onForget?: () => void }) {
  return (
    <section data-testid="settings" className="card">
      <h2>Security</h2>
      <Devices />
      <QuickSend />
      <Activity />
      {onForget && (
        <p style={{ marginTop: "var(--s-5)" }}>
          <button className="btn danger" data-testid="reset" onClick={onForget}>Forget this browser</button>
        </p>
      )}
    </section>
  );
}
