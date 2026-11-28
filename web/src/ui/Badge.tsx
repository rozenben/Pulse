// Security-state badges (§5.6.7). States differ by glyph and text, never by
// colour alone. A grace message never shows the shield.
import type { Badge as B } from "../core/messaging.js";

export type BadgeState = B | "needs-verification";

const SPEC: Record<BadgeState, { glyph: string; text: string; aria: string }> = {
  verified: { glyph: "🛡", text: "Biometrically verified", aria: "biometrically verified" },
  grace: { glyph: "🔗", text: "Grace · linked to verified message", aria: "grace, linked to verified message" },
  "needs-verification": { glyph: "⚠", text: "Needs verification — not sent", aria: "needs verification, not sent" },
};

export function ariaSuffix(s: BadgeState): string {
  return SPEC[s].aria;
}

export function Badge({ state, anchorId }: { state: BadgeState; anchorId?: string }) {
  const s = SPEC[state];
  const body = (
    <>
      <span data-testid="badge-glyph" aria-hidden="true">
        {s.glyph}
      </span>{" "}
      <span data-testid="badge-text">{s.text}</span>
    </>
  );
  return (
    <span className={`badge badge-${state}`} data-testid="badge" data-state={state}>
      {state === "grace" && anchorId ? (
        <a href={`#msg-${anchorId}`} data-testid="anchor-link" onClick={(e) => {
          e.preventDefault();
          document.getElementById(`msg-${anchorId}`)?.scrollIntoView();
        }}>
          {body}
        </a>
      ) : (
        body
      )}
    </span>
  );
}
