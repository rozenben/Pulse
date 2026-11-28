// Security-state badges (§5.6.7). States differ by icon shape and text,
// never by colour alone. A grace message never shows the shield.
import { useState } from "react";
import type { Badge as B } from "../core/messaging.js";
import { Sheet } from "./components.js";
import { Icon, IconName } from "./icons.js";

export type BadgeState = B | "needs-verification";

const SPEC: Record<BadgeState, { glyph: IconName; text: string; aria: string; title: string; explain: string }> = {
  verified: {
    glyph: "shield",
    text: "Biometrically verified",
    aria: "biometrically verified",
    title: "Shield — biometrically verified",
    explain:
      "The sender confirmed this exact message with a fingerprint or face check on their device. Your device checked the signature against the sender's device ledger before showing it.",
  },
  grace: {
    glyph: "link",
    text: "Grace · linked to verified message",
    aria: "grace, linked to verified message",
    title: "Link — quick-send (grace)",
    explain:
      "Sent without a new biometric check, shortly after a verified message from the same device, within the limits you allow. It is cryptographically chained to that verified message, but not individually verified.",
  },
  "needs-verification": {
    glyph: "warning",
    text: "Needs verification — not sent",
    aria: "needs verification, not sent",
    title: "Warning — needs verification",
    explain:
      "This message was not confirmed with your fingerprint or face, so it has not left this browser. Tap Send to verify and send it.",
  },
};

export function ariaSuffix(s: BadgeState): string {
  return SPEC[s].aria;
}

/** The three states with icon + words, for legends and info sheets. */
export function BadgeLegend({ highlight }: { highlight?: BadgeState }) {
  return (
    <ul className="legend" data-testid="badge-legend">
      {(Object.keys(SPEC) as BadgeState[]).map((k) => (
        <li key={k} className={`legend-row badge-${k} ${highlight === k ? "on" : ""}`} data-state={k}>
          <Icon name={SPEC[k].glyph} size={22} />
          <div>
            <strong>{SPEC[k].title}</strong>
            <p className="small muted">{SPEC[k].explain}</p>
          </div>
        </li>
      ))}
    </ul>
  );
}

export function Badge({ state, anchorId }: { state: BadgeState; anchorId?: string }) {
  const s = SPEC[state];
  const [open, setOpen] = useState(false);
  const body = (
    <>
      <span data-testid="badge-glyph" data-glyph={s.glyph} aria-hidden="true">
        <Icon name={s.glyph} size={14} />
      </span>{" "}
      <span data-testid="badge-text">{s.text}</span>
    </>
  );
  return (
    <span className={`badge badge-${state}`} data-testid="badge" data-state={state}>
      {state === "grace" && anchorId ? (
        <a
          href={`#msg-${anchorId}`}
          data-testid="anchor-link"
          onClick={(e) => {
            e.preventDefault();
            document.getElementById(`msg-${anchorId}`)?.scrollIntoView();
          }}
        >
          {body}
        </a>
      ) : (
        body
      )}
      <button type="button" className="badge-info" data-testid="badge-info" aria-label={`What does "${s.text}" mean?`} onClick={() => setOpen(true)}>
        <Icon name="info" size={14} />
      </button>
      <Sheet open={open} onClose={() => setOpen(false)} title="Message verification">
        <div data-testid="badge-sheet">
          <BadgeLegend highlight={state} />
          <button type="button" className="btn block secondary" onClick={() => setOpen(false)}>
            Close
          </button>
        </div>
      </Sheet>
    </span>
  );
}
