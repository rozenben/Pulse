// Reusable design-system components. Styling lives in styles.css tokens.
import { ReactNode, useEffect } from "react";
import { Icon, IconName } from "./icons.js";

type BtnProps = React.ButtonHTMLAttributes<HTMLButtonElement> & {
  variant?: "primary" | "secondary" | "ghost" | "danger";
  block?: boolean;
  size?: "sm" | "md";
};
export function Button({ variant = "primary", block, size = "md", className = "", ...rest }: BtnProps) {
  const cls = ["btn", variant !== "primary" ? variant : "", block ? "block" : "", size === "sm" ? "sm" : "", className].filter(Boolean).join(" ");
  return <button className={cls} {...rest} />;
}

export function Input(props: React.InputHTMLAttributes<HTMLInputElement> & { label?: string }) {
  const { label, id, ...rest } = props;
  return (
    <div>
      {label && <label className="field" htmlFor={id}>{label}</label>}
      <input id={id} className="input" {...rest} />
    </div>
  );
}

export function Card({ children, className = "", ...rest }: React.HTMLAttributes<HTMLElement> & { children: ReactNode }) {
  return <article className={`card ${className}`} {...rest}>{children}</article>;
}

function hashOf(s: string): number {
  let h = 0;
  for (const c of s) h = (h * 31 + c.charCodeAt(0)) >>> 0;
  return h;
}
/** First grapheme (emoji- and combining-mark-safe) of s. */
function firstGrapheme(s: string): string {
  const Seg = (Intl as any).Segmenter;
  if (Seg) for (const g of new Seg(undefined, { granularity: "grapheme" }).segment(s)) return g.segment;
  return [...s][0] ?? "";
}
/** Initials from a display name in any script: the first grapheme of the
 *  first two words (one for a single word), in logical order so RTL names
 *  render correctly with dir="auto". */
export function initialsOf(name: string): string {
  const parts = name.trim().split(/[\s._-]+/u).filter(Boolean);
  const out = parts.slice(0, 2).map(firstGrapheme).join("");
  return out ? out.toLocaleUpperCase() : "?";
}
/** Initials avatar with a stable token colour derived from the id. */
export function Avatar({ name, id, size = 40 }: { name: string; id?: string; size?: number }) {
  const clean = name.replace(/^@/, "").replace(/^(usr|cred|dev)_/, "");
  const initials = initialsOf(clean);
  const n = (hashOf(id ?? name) % 6) + 1;
  return (
    <span className="avatar" aria-hidden="true" dir="auto" data-initials={initials} style={{ width: size, height: size, fontSize: size * 0.38, background: `var(--av-${n})` }}>
      {initials}
    </span>
  );
}

export function Pill({ tone = "neutral", children, ...rest }: { tone?: "neutral" | "success" | "warn" | "danger" | "brand"; children: ReactNode } & React.HTMLAttributes<HTMLSpanElement>) {
  return <span className={`badge ${tone}`} {...rest}>{children}</span>;
}

export function Spinner({ label = "Loading" }: { label?: string }) {
  return <span className="spinner" role="status" aria-label={label} />;
}

export function Sheet({ open, onClose, title, children }: { open: boolean; onClose: () => void; title: string; children: ReactNode }) {
  useEffect(() => {
    if (!open) return;
    const f = (e: KeyboardEvent) => e.key === "Escape" && onClose();
    addEventListener("keydown", f);
    return () => removeEventListener("keydown", f);
  }, [open, onClose]);
  if (!open) return null;
  return (
    <div className="overlay" onClick={onClose}>
      <div className="sheet" role="dialog" aria-modal="true" aria-label={title} onClick={(e) => e.stopPropagation()}>
        <h3>{title}</h3>
        {children}
      </div>
    </div>
  );
}

export function Toast({ msg, onDone }: { msg: string | null; onDone: () => void }) {
  useEffect(() => {
    if (!msg) return;
    const t = setTimeout(onDone, 3500);
    return () => clearTimeout(t);
  }, [msg, onDone]);
  return msg ? <div className="toast" role="status" data-testid="toast">{msg}</div> : null;
}

export function EmptyState({ icon, title, children }: { icon: IconName; title: string; children?: ReactNode }) {
  return (
    <div className="empty" data-testid="empty">
      <div className="icon" aria-hidden="true"><Icon name={icon} size={40} /></div>
      <h3>{title}</h3>
      {children && <div className="small">{children}</div>}
    </div>
  );
}

/** Shown while the OS biometric (WebAuthn UV) prompt is open. */
export function BiometricPrompt({ testid }: { testid: string }) {
  return (
    <div className="biometric" data-testid={testid} role="status">
      <span className="fp" aria-hidden="true"><Icon name="fingerprint" size={22} /></span>
      <span>Confirm with your fingerprint or face to continue…</span>
    </div>
  );
}

export function relTime(iso: string | number | undefined, now = Date.now()): string {
  if (iso === undefined || iso === null) return "";
  const t = typeof iso === "number" ? iso : Date.parse(iso);
  if (!Number.isFinite(t)) return String(iso);
  const s = Math.max(0, Math.round((now - t) / 1000));
  if (s < 45) return "just now";
  if (s < 3600) return `${Math.round(s / 60)} min ago`;
  if (s < 86400) return `${Math.round(s / 3600)} h ago`;
  if (s < 7 * 86400) return `${Math.round(s / 86400)} d ago`;
  return new Date(t).toLocaleDateString();
}

/** Plain-language explanations for server error codes (RFC 9457 `code`). */
const FRIENDLY: Record<string, string> = {
  ROLE_NOT_PERMITTED: "This device's role can't do that. Ask your phone (your primary device) to do it instead.",
  OTP_RATE_LIMITED: "Too many codes were requested. Please wait a little while before asking for another one.",
  OTP_INVALID: "That code didn't match. Check the latest code and try again.",
  OTP_EXPIRED: "That code has expired. Request a new one.",
  ATTESTATION_REJECTED: "This passkey couldn't be verified as a device-bound key. Use a passkey stored on this device, not a synced one.",
  SESSION_INVALID: "Your session has ended. Please sign in again.",
  ONBOARDING_SCOPE: "Finish setting up this device before using the app.",
  ONBOARDING_VETOED: "A sign-in to this account was rejected from one of your devices. Try again in 24 hours.",
  DEVICE_LIMIT: "You've reached the maximum number of devices. Remove one from your phone first.",
  ACCOUNT_FROZEN: "Your account is frozen. Unfreeze it from a trusted device.",
  CREDENTIAL_ON_HOLD: "This device is still waiting for approval.",
  CREDENTIAL_REVOKED: "This device was removed from your account.",
  PROBATION_RESTRICTED: "This device is new and can't do that yet.",
  BAV_UNAVAILABLE: "Verification is temporarily unavailable. Nothing was sent; please try again shortly.",
  RATE_LIMITED: "You're doing that too often. Please slow down a little.",
  ASSERTION_UV_MISSING: "Your fingerprint or face wasn't confirmed, so nothing was sent.",
  FORBIDDEN_TARGET: "You can't post or reply there.",
  VERSION_CONFLICT: "This post changed in the meantime. Reload and try again.",
};
export function friendlyError(e: any): string {
  const code: string | undefined = e?.code;
  const detail: string | undefined = e?.body?.detail;
  if (code && FRIENDLY[code]) return `${FRIENDLY[code]} (${code})`;
  if (code) return detail ? `${detail} (${code})` : code;
  return String(e?.message ?? e);
}
