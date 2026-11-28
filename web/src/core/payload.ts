// Single-action signed payload for a WebAuthn credential (§4.4, D-1, D-5):
// no `seq` (the authenticator's signCount is the counter).

export interface Target {
  type: "conversation" | "timeline" | "group" | "page" | "post" | "comment" | "call";
  id: string;
}

export interface Challenge {
  challenge_id: string;
  challenge: string;
}

export interface SignedPayload {
  v: 1;
  action_type: string;
  actor_id: string;
  credential_id: string;
  target: Target;
  content_hash: string;
  challenge_id: string;
  challenge: string;
  client_action_id: string;
  client_ts: number;
}

export function buildPayload(a: {
  actionType: string;
  actorId: string;
  credentialId: string;
  target: Target;
  contentHash: string;
  challenge: Challenge;
  clientActionId: string;
  clientTs: number;
}): SignedPayload {
  if (!/^sha256:[0-9a-f]{64}$/.test(a.contentHash)) throw new Error("content_hash must be sha256:<hex>");
  return {
    v: 1,
    action_type: a.actionType,
    actor_id: a.actorId,
    credential_id: a.credentialId,
    target: a.target,
    content_hash: a.contentHash,
    challenge_id: a.challenge.challenge_id,
    challenge: a.challenge.challenge,
    client_action_id: a.clientActionId,
    client_ts: Math.trunc(a.clientTs),
  };
}

/** Content-hash inputs (§3.3); hashed as SHA-256(JCS(input)). */
export const contentInputs = {
  post: (text: string, audience: string) => ({ text, media: [], audience }),
  postEdit: (text: string, audience: string, baseVersion: number) => ({
    text,
    media: [],
    audience,
    base_version: baseVersion,
  }),
  comment: (text: string) => ({ text, media: [] }),
  reaction: (reaction: string | null) => ({ reaction }),
};
