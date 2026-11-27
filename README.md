# Pulse

A social app that combines WhatsApp-style private and group messaging with a Facebook-style social network. Every message, post, comment and like must be authorized by on-device biometric verification (fingerprint or face).

- [System Design Document (Revision 2)](docs/DESIGN.md): threat model, the biometric Action Assertion protocol, UX, E2E encryption, architecture, data model, APIs, sequence diagrams, scaling, compliance and roadmap. Revision 2 adds E2EE audio/video calls, the Single Primary device model with OTP onboarding, store-and-forward message storage, a 1:1 chat grace period, and manual encrypted backup and import.
- [pulse-builder](builder/README.md): the automated routine that builds the reference implementation from the design, milestone by milestone, using the cheaperinference API.
