Read the full design document below and write the **Implementation Digest**: a dense, precise reference (at most ~6,000 words) that an engineer implementing any part of Pulse keeps open at all times. It replaces re-reading the full document for most work. Include:

1. The security invariants, numbered (INV-1, INV-2, …), each one line, testable, with its § reference. Include the Revision 2 changes (grace period, store-and-forward, Single Primary device model, calls, backup).
2. All gated action types and management assertion types, and exactly which operations are session-only.
3. The canonical Action Assertion payload format(s) and signing inputs, byte-exact (domain separators, JCS, hashing), including batch, grace-chain and call variants.
4. The BAV verification checklist, condensed but complete, in order.
5. Credential/device state machine and roles (states, transitions, caps, timings).
6. Store-and-forward rules (delivery sets, acks, TTLs, what is retained and for how long).
7. Key data model tables and columns (names only, key constraints).
8. Key API endpoints (method, path, purpose, required assertion) and error codes.
9. Numeric parameters (TTLs, limits, defaults, maximums) in one table.
10. Known inconsistencies in the document and the resolution to use (the Revision 2 change summary lists several).

Output only the digest in Markdown.
