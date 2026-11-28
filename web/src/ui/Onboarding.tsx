import { useEffect, useState } from "react";
import { displayNameError, enrollWebAuthn, existingDisplayName, setDisplayName, startOnboarding, tryComplete, verifyOtp } from "../core/enroll.js";
import { loadState } from "../core/state.js";
import { Button, Card, Input, Spinner, friendlyError } from "./components.js";
import { PhoneInput } from "./PhoneInput.js";

type Step = "handle" | "otp" | "name" | "enroll" | "approve";
const STEPS: Step[] = ["handle", "otp", "name", "enroll", "approve"];
const TITLES: Record<Step, [string, string]> = {
  handle: ["Welcome to Pulse", "Enter the phone number of your Pulse account. We'll send you a one-time code."],
  otp: ["Enter your code", "We sent a 6-digit code. It expires in 5 minutes."],
  name: ["Your name", "This is how you appear in chats and in other people's contacts. Any language works. Your @username is made from it."],
  enroll: ["Create a passkey", "Your browser will ask for your fingerprint, face or screen lock. Every message you send and call you place is confirmed this way."],
  approve: ["Approve on your phone", "For your safety, a new browser must be approved from your phone (your primary device)."],
};

function initialStep(): Step {
  const s = loadState();
  if (s.qr && s.onboardingToken) return "approve";
  if (s.onboardingToken) return s.displayName ? "enroll" : "name";
  if (s.onboardingId) return "otp";
  return "handle";
}

export function Onboarding({ onDone, onStartOver }: { onDone: () => void; onStartOver: () => Promise<void> }) {
  const [step, setStep] = useState<Step>(initialStep);
  const [handle, setHandle] = useState("");
  const [useEmail, setUseEmail] = useState(false);
  const [code, setCode] = useState("");
  const [name, setName] = useState("My browser");
  const [fullName, setFullName] = useState(() => loadState().displayName ?? "");
  const [prefilled, setPrefilled] = useState(false);
  const [err, setErr] = useState("");
  const [busy, setBusy] = useState(false);

  const run = async (f: () => Promise<void>) => {
    setErr("");
    setBusy(true);
    try {
      await f();
    } catch (e: any) {
      setErr(friendlyError(e));
    } finally {
      setBusy(false);
    }
  };

  useEffect(() => {
    if (step !== "approve") return;
    const t = setInterval(() => {
      tryComplete()
        .then((ok) => ok && onDone())
        .catch((e) => setErr(friendlyError(e)));
    }, 1000);
    return () => clearInterval(t);
  }, [step, onDone]);

  // Existing account: prefill its current display name (changeable).
  useEffect(() => {
    if (step !== "name" || prefilled) return;
    setPrefilled(true);
    existingDisplayName()
      .then((n) => n && !loadState().displayName && setFullName((cur) => cur || n))
      .catch(() => undefined);
  }, [step, prefilled]);
  const nameErr = displayNameError(fullName);

  const idx = STEPS.indexOf(step);
  const [title, sub] = TITLES[step];
  const qr = loadState().qr;
  return (
    <div className="onboard" data-testid="screen-onboarding">
      <div className="panel">
        <div className="hero">
          <span className="brandmark"><span className="dot">P</span>Pulse</span>
          <p className="muted small">Every message and call, confirmed by you.</p>
        </div>
        <Card>
          <div className="steps" aria-label={`Step ${idx + 1} of ${STEPS.length}`} data-testid="progress">
            {STEPS.map((s, i) => <span key={s} className={`st ${i <= idx ? "done" : ""}`} />)}
          </div>
          <div className="steplabel">Step {idx + 1} of {STEPS.length}</div>
          <h2>{title}</h2>
          <p className="muted small">{sub}</p>
          {step === "handle" && (
            <form className="stack" onSubmit={(e) => (e.preventDefault(), run(async () => (await startOnboarding(handle), setStep("otp"))))}>
              {useEmail ? (
                <Input id="ob-handle" label="Email" data-testid="handle-email" type="email" inputMode="email" autoComplete="email" placeholder="you@example.com" value={handle} onChange={(e) => setHandle(e.target.value)} />
              ) : (
                <PhoneInput id="ob-handle" label="Phone number" testId="handle" onChange={(v) => setHandle(v.e164 ?? "")} />
              )}
              <button type="button" className="linkbtn xs" data-testid="use-email" onClick={() => (setUseEmail(!useEmail), setHandle(""))}>
                {useEmail ? "Use phone number instead" : "Use email instead"}
              </button>
              <Button block data-testid="start" disabled={busy || !handle.trim()}>{busy ? <Spinner /> : "Send code"}</Button>
            </form>
          )}
          {step === "otp" && (
            <form className="stack" onSubmit={(e) => (e.preventDefault(), run(async () => (await verifyOtp(code), setStep("name"))))}>
              <Input id="ob-otp" label="6-digit code" data-testid="otp" inputMode="numeric" autoComplete="one-time-code" placeholder="123456" value={code} onChange={(e) => setCode(e.target.value)} />
              <Button block data-testid="verify-otp" disabled={busy}>{busy ? <Spinner /> : "Verify"}</Button>
              <DevCode handle={handle || loadState().handle || ""} onUse={setCode} />
            </form>
          )}
          {step === "name" && (
            <form className="stack" onSubmit={(e) => {
              e.preventDefault();
              if (nameErr) return setErr(nameErr);
              setErr("");
              setDisplayName(fullName);
              setStep("enroll");
            }}>
              <Input id="ob-fullname" label="Your name" data-testid="display-name" dir="auto" autoComplete="name" maxLength={80}
                placeholder="e.g. Dana Cohen" required value={fullName} onChange={(e) => setFullName(e.target.value)} />
              <Button block data-testid="save-name" disabled={!!nameErr}>Continue</Button>
            </form>
          )}
          {step === "enroll" && (
            <form className="stack" onSubmit={(e) => (e.preventDefault(), run(async () => (await enrollWebAuthn(name), setStep("approve"))))}>
              <Input id="ob-name" label="Name this device" data-testid="device-name" value={name} onChange={(e) => setName(e.target.value)} />
              <Button block data-testid="enroll" disabled={busy}>{busy ? <Spinner label="Waiting for your fingerprint or face" /> : "Create passkey"}</Button>
              {busy && <p className="hint">Confirm with your fingerprint or face in the browser prompt…</p>}
            </form>
          )}
          {step === "approve" && (
            <div className="stack">
              <div className="row"><Spinner /><span>Waiting for approval from your phone…</span></div>
              <p className="hint">Open Pulse on your phone and scan or paste this link code:</p>
              <code className="qr" data-testid="qr">{qr}</code>
            </div>
          )}
          {err && <div className="notice error" role="alert" data-testid="error">{err}</div>}
          {step !== "handle" && (
            <div className="startover">
              <Button type="button" variant="ghost" block data-testid="start-over" onClick={() => run(onStartOver)}>
                Start over / use a different number
              </Button>
              <p className="xs muted">Code expired, wrong number, or link timed out? Start again from the beginning.</p>
            </div>
          )}
        </Card>
        <div className="devpanel" data-testid="dev-panel">
          <strong>Developer mode</strong>
          <p style={{ margin: "var(--s-1) 0" }}>
            No real SMS is sent. One-time codes and notifications appear in the <a href="#/outbox">dev outbox</a>.
          </p>
          {step === "approve" && qr && (
            <p style={{ margin: 0 }}>Approve with the simulated phone: <code>.dev/bin/pulse-devprimary approve --qr '{qr}'</code></p>
          )}
        </div>
      </div>
    </div>
  );
}

/** Dev only: the newest one-time code sent to this handle (the dev outbox; 404 in production, then hidden). */
function DevCode({ handle, onUse }: { handle: string; onUse: (c: string) => void }) {
  const [code, setCode] = useState<string>();
  // Public review mode only: why no code will appear in this browser (the
  // review gate adds `review_notice` to its scoped outbox response).
  const [notice, setNotice] = useState<{ code: string; message: string }>();
  useEffect(() => {
    const h = handle.includes("@") ? handle.trim().toLowerCase() : handle.replace(/[\s().-]/g, "");
    if (!h) return;
    const load = () =>
      fetch(`/v1/dev/outbox?order=desc&limit=20&recipient=${encodeURIComponent(h)}`)
        .then((r) => (r.ok ? r.json() : { entries: [] }))
        .then((j) => {
          setCode((j.entries ?? []).find((e: any) => e.kind === "otp")?.body?.code);
          setNotice(typeof j.review_notice?.message === "string" ? j.review_notice : undefined);
        })
        .catch(() => undefined);
    void load();
    const t = setInterval(load, 2000);
    return () => clearInterval(t);
  }, [handle]);
  if (!code && notice) {
    return <div className="notice error" role="alert" data-testid="review-notice" data-code={notice.code}>{notice.message}</div>;
  }
  if (!code) return null;
  return (
    <div className="notice" data-testid="dev-code">
      Developer mode, your code: <code className="otp-code">{code}</code>{" "}
      <button type="button" className="btn secondary sm" data-testid="dev-code-use" onClick={() => onUse(code)}>Use it</button>
    </div>
  );
}

export function Outbox() {
  const [rows, setRows] = useState<any[]>([]);
  useEffect(() => {
    const load = () =>
      fetch("/v1/dev/outbox?limit=100&order=desc")
        .then((r) => (r.ok ? r.json() : { entries: [] }))
        .then((j) => setRows(j.entries ?? []));
    load();
    const t = setInterval(load, 2000);
    return () => clearInterval(t);
  }, []);
  return (
    <div className="content" data-testid="screen-outbox">
      <Card>
        <div className="row" style={{ justifyContent: "space-between" }}>
          <h2 style={{ margin: 0 }}>Dev outbox</h2>
          <a className="btn secondary sm" href="#/" onClick={(e) => (e.preventDefault(), history.length > 1 ? history.back() : (location.hash = "#/"))}>← Back</a>
        </div>
        <p className="hint">One-time codes and notifications (development only), newest first.</p>
        <table className="outbox-table">
          <tbody>
            {rows.map((r) => (
              <tr key={r.id} data-testid="outbox-row">
                <td>{r.recipient}<div className="xs muted">{r.created_at}</div></td>
                <td>{r.kind}</td>
                <td>{r.kind === "otp" ? <code className="otp-code">{r.body?.code}</code> : <code>{JSON.stringify(r.body)}</code>}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </Card>
    </div>
  );
}
