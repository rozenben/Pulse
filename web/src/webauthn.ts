// WebAuthn request options for gated actions. Every gated action signs the
// Action Assertion digest with user verification REQUIRED (DESIGN §4.6).
// The full client arrives in M23; this module pins the non-negotiable options.

export interface AssertionRequest {
  /** The 32-byte PULSE-AA-v1 digest of the canonical payload. */
  digest: Uint8Array;
  rpId: string;
  allowCredentialIds: Uint8Array[];
  timeoutMs?: number;
}

export function buildRequestOptions(req: AssertionRequest): {
  challenge: Uint8Array;
  rpId: string;
  userVerification: "required";
  allowCredentials: { type: "public-key"; id: Uint8Array }[];
  timeout: number;
} {
  if (req.digest.length !== 32) {
    throw new Error("digest must be 32 bytes");
  }
  if (req.allowCredentialIds.length === 0) {
    throw new Error("at least one credential is required");
  }
  return {
    challenge: req.digest,
    rpId: req.rpId,
    userVerification: "required",
    allowCredentials: req.allowCredentialIds.map((id) => ({ type: "public-key", id })),
    timeout: req.timeoutMs ?? 60_000,
  };
}
