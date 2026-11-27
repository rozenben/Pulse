//! Pulse core: canonical payloads, digests and assertion verification.
//!
//! Milestone M01 provides only the crate skeleton and the domain-separation
//! constants that every later milestone builds on (DESIGN §4.4, §5.6.3).

#![forbid(unsafe_code)]

/// Domain separator for ASK Action Assertions (`PULSE-AA-v1` ‖ 0x00).
pub const DOMAIN_ACTION_ASSERTION: &[u8] = b"PULSE-AA-v1\x00";
/// Domain separator for Grace Key assertions (`PULSE-GA-v1` ‖ 0x00).
pub const DOMAIN_GRACE_ASSERTION: &[u8] = b"PULSE-GA-v1\x00";

/// Version of the signed payload format (`"v": 1`).
pub const PAYLOAD_VERSION: u32 = 1;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn domain_separators_are_distinct_and_nul_terminated() {
        assert_ne!(DOMAIN_ACTION_ASSERTION, DOMAIN_GRACE_ASSERTION);
        assert_eq!(*DOMAIN_ACTION_ASSERTION.last().unwrap(), 0u8);
        assert_eq!(*DOMAIN_GRACE_ASSERTION.last().unwrap(), 0u8);
        assert_eq!(&DOMAIN_ACTION_ASSERTION[..11], b"PULSE-AA-v1");
    }
}
