//! Device simulator skeleton. Implemented in milestone M04.

#![forbid(unsafe_code)]

/// Returns the payload version this simulator signs.
pub fn payload_version() -> u32 {
    pulse_core::PAYLOAD_VERSION
}

#[cfg(test)]
mod tests {
    #[test]
    fn uses_core_version() {
        assert_eq!(super::payload_version(), 1);
    }
}
