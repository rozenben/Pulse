//! Pulse BAV binary. Implemented from milestone M06; M01 is a skeleton.

#![forbid(unsafe_code)]

fn main() {
    eprintln!("pulse-bav: not implemented yet (milestone M06)");
    std::process::exit(2);
}

#[cfg(test)]
mod tests {
    #[test]
    fn links_core() {
        assert_eq!(pulse_core::PAYLOAD_VERSION, 1);
    }
}
