import { useEffect, useState } from "react";
import { enrollWebAuthn, startOnboarding, tryComplete, verifyOtp } from "../core/enroll.js";
import { loadState } from "../core/state.js";

type Step = "handle" | "otp" | "enroll" | "approve";

function initialStep(): Step {
  const s = loadState();
  if (s.qr && s.onboardingToken) return "approve";
  if (s.onboardingToken) return "enroll";
  if (s.onboardingId) return "otp";
  return "handle";
}

export function Onboarding({ onDone }: { onDone: () => void }) {
  const [step, setStep] = useState<Step>(initialStep);
  const [handle, setHandle] = useState("");
  const [code, setCode] = useState("");
  const [name, setName] = useState("My browser");
  const [err, setErr] = useState("");
  const [busy, setBusy] = useState(false);

  // Show the server's explanation next to the code (RFC 9457 `detail`).
  const describe = (e: any): string => {
    const detail = e?.body?.detail;
    const code = e?.code ?? e?.message ?? String(e);
    return detail ? `${code}: ${detail}` : code;
  };

  const run = async (f: () => Promise<void>) => {
    setErr("");
    setBusy(true);
    try {
      await f();
    } catch (e: any) {
      setErr(describe(e));
    } finally {
      setBusy(false);
    }
  };

  useEffect(() => {
    if (step !== "approve") return;
    const t = setInterval(() => {
      tryComplete()
        .then((ok) => ok && onDone())
        .catch((e) => setErr(describe(e)));
    }, 1000);
    return () => clearInterval(t);
  }, [step, onDone]);

  return (
    <section>
      <h2>Link this browser</h2>
      <p className="hint">
        A browser is a LINKED signing device: its WebAuthn credential needs approval from your phone (primary).
        One-time codes appear on the <a href="#/outbox">dev outbox</a> page.
      </p>
      {step === "handle" && (
        <form onSubmit={(e) => (e.preventDefault(), run(async () => (await startOnboarding(handle), setStep("otp"))))}>
          <input data-testid="handle" placeholder="phone (+1555…) or email" value={handle} onChange={(e) => setHandle(e.target.value)} />
          <button data-testid="start" disabled={busy}>Send code</button>
        </form>
      )}
      {step === "otp" && (
        <form onSubmit={(e) => (e.preventDefault(), run(async () => (await verifyOtp(code), setStep("enroll"))))}>
          <input data-testid="otp" placeholder="6-digit code" value={code} onChange={(e) => setCode(e.target.value)} />
          <button data-testid="verify-otp" disabled={busy}>Verify</button>
        </form>
      )}
      {step === "enroll" && (
        <form onSubmit={(e) => (e.preventDefault(), run(async () => (await enrollWebAuthn(name), setStep("approve"))))}>
          <input data-testid="device-name" value={name} onChange={(e) => setName(e.target.value)} />
          <button data-testid="enroll" disabled={busy}>Create passkey (user verification required)</button>
        </form>
      )}
      {step === "approve" && (
        <div>
          <p>Waiting for your primary device to approve this browser. QR payload:</p>
          <code data-testid="qr">{loadState().qr}</code>
          <p className="hint">Dev: <code>.dev/bin/pulse-devprimary approve --qr '{loadState().qr}'</code></p>
        </div>
      )}
      {err && <p className="error" data-testid="error">{err}</p>}
    </section>
  );
}

export function Outbox() {
  const [rows, setRows] = useState<any[]>([]);
  useEffect(() => {
    const load = () =>
      fetch("/v1/dev/outbox?limit=50")
        .then((r) => (r.ok ? r.json() : { entries: [] }))
        .then((j) => setRows([...(j.entries ?? [])].reverse()));
    load();
    const t = setInterval(load, 2000);
    return () => clearInterval(t);
  }, []);
  return (
    <section>
      <h2>Dev outbox (OTP codes and notifications)</h2>
      <table>
        <tbody>
          {rows.map((r) => (
            <tr key={r.id} data-testid="outbox-row">
              <td>{r.created_at}</td>
              <td>{r.recipient}</td>
              <td>{r.kind}</td>
              <td><code>{r.kind === "otp" ? r.body?.code : JSON.stringify(r.body)}</code></td>
            </tr>
          ))}
        </tbody>
      </table>
    </section>
  );
}
