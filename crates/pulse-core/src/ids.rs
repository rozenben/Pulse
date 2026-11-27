//! Prefixed wire identifiers <-> UUIDv7 storage form (digest D-28).
//!
//! Wire form: `<prefix>_<26 Crockford base32 chars, uppercase>` encoding the
//! 128 bits of a UUIDv7 big-endian (ULID-style, as in the DESIGN examples
//! `usr_01HZX3Q9…`). The mapping is a bijection: decoding accepts only the
//! canonical encoding (uppercase, no excluded letters, first char `0`–`7`) and
//! only RFC 9562 version-7 UUIDs, so one entity has exactly one wire form and
//! signed payloads stay byte-stable.
//!
//! `client_action_id` uses the plain hyphenated lowercase UUIDv7 form.

use std::fmt;
use std::str::FromStr;

use uuid::Uuid;

use crate::error::{CoreError, Result};

const CROCKFORD: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// Entity kinds and their wire prefixes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IdKind {
    User,
    Credential,
    Device,
    Challenge,
    Assertion,
    Conversation,
    Post,
    Comment,
    Call,
    Group,
    Page,
    Media,
    Message,
    Onboarding,
    LinkSession,
}

impl IdKind {
    /// All kinds (used for prefix lookup).
    pub const ALL: [IdKind; 15] = [
        IdKind::User,
        IdKind::Credential,
        IdKind::Device,
        IdKind::Challenge,
        IdKind::Assertion,
        IdKind::Conversation,
        IdKind::Post,
        IdKind::Comment,
        IdKind::Call,
        IdKind::Group,
        IdKind::Page,
        IdKind::Media,
        IdKind::Message,
        IdKind::Onboarding,
        IdKind::LinkSession,
    ];

    /// Wire prefix (without the underscore).
    pub fn prefix(self) -> &'static str {
        match self {
            IdKind::User => "usr",
            IdKind::Credential => "cred",
            IdKind::Device => "dev",
            IdKind::Challenge => "chl",
            IdKind::Assertion => "aa",
            IdKind::Conversation => "cnv",
            IdKind::Post => "pst",
            IdKind::Comment => "cmt",
            IdKind::Call => "call",
            IdKind::Group => "grp",
            IdKind::Page => "page",
            IdKind::Media => "med",
            IdKind::Message => "msg",
            IdKind::Onboarding => "onb",
            IdKind::LinkSession => "lnk",
        }
    }

    /// Look up a kind by prefix.
    pub fn from_prefix(p: &str) -> Option<IdKind> {
        IdKind::ALL.into_iter().find(|k| k.prefix() == p)
    }
}

/// A typed identifier: kind plus UUIDv7.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct PulseId {
    pub kind: IdKind,
    pub uuid: Uuid,
}

impl PulseId {
    /// Wrap a UUID; it must be version 7.
    pub fn new(kind: IdKind, uuid: Uuid) -> Result<Self> {
        check_v7(&uuid)?;
        Ok(PulseId { kind, uuid })
    }

    /// Build a UUIDv7 id from a millisecond timestamp and 10 random bytes.
    pub fn from_parts(kind: IdKind, unix_ms: u64, random: [u8; 10]) -> Self {
        PulseId {
            kind,
            uuid: uuid_v7(unix_ms, random),
        }
    }

    /// Parse any prefixed id.
    pub fn parse(s: &str) -> Result<Self> {
        let (prefix, body) = s
            .split_once('_')
            .ok_or_else(|| CoreError::InvalidId(format!("{s:?}: missing prefix")))?;
        let kind = IdKind::from_prefix(prefix)
            .ok_or_else(|| CoreError::InvalidId(format!("{s:?}: unknown prefix")))?;
        let uuid =
            decode_base32(body).ok_or_else(|| CoreError::InvalidId(format!("{s:?}: bad body")))?;
        check_v7(&uuid).map_err(|_| CoreError::InvalidId(format!("{s:?}: not a UUIDv7")))?;
        Ok(PulseId { kind, uuid })
    }

    /// Parse an id that must be of `kind`.
    pub fn parse_kind(s: &str, kind: IdKind) -> Result<Self> {
        let id = Self::parse(s)?;
        if id.kind != kind {
            return Err(CoreError::InvalidId(format!(
                "{s:?}: expected prefix {}_",
                kind.prefix()
            )));
        }
        Ok(id)
    }

    /// Wire form.
    pub fn to_wire(&self) -> String {
        format!("{}_{}", self.kind.prefix(), encode_base32(&self.uuid))
    }
}

impl fmt::Display for PulseId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_wire())
    }
}

impl fmt::Debug for PulseId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PulseId({})", self.to_wire())
    }
}

impl FromStr for PulseId {
    type Err = CoreError;
    fn from_str(s: &str) -> Result<Self> {
        Self::parse(s)
    }
}

/// Build a UUIDv7 (RFC 9562) from a 48-bit ms timestamp and 74 random bits.
pub fn uuid_v7(unix_ms: u64, random: [u8; 10]) -> Uuid {
    uuid::Builder::from_unix_timestamp_millis(unix_ms, &random).into_uuid()
}

/// Validate a `client_action_id`: canonical hyphenated lowercase UUIDv7.
pub fn parse_client_action_id(s: &str) -> Result<Uuid> {
    let u = Uuid::parse_str(s).map_err(|e| CoreError::InvalidId(format!("{s:?}: {e}")))?;
    if u.hyphenated().to_string() != s {
        return Err(CoreError::InvalidId(format!(
            "{s:?}: not canonical hyphenated lowercase"
        )));
    }
    check_v7(&u).map_err(|_| CoreError::InvalidId(format!("{s:?}: not a UUIDv7")))?;
    Ok(u)
}

fn check_v7(u: &Uuid) -> Result<()> {
    if u.get_version_num() != 7 || u.get_variant() != uuid::Variant::RFC4122 {
        return Err(CoreError::InvalidId(format!(
            "{u} is not an RFC 9562 UUIDv7"
        )));
    }
    Ok(())
}

fn encode_base32(u: &Uuid) -> String {
    let n = u.as_u128();
    (0..26)
        .map(|i| {
            let shift = 5 * (25 - i);
            CROCKFORD[((n >> shift) & 0x1f) as usize] as char
        })
        .collect()
}

fn decode_base32(s: &str) -> Option<Uuid> {
    let b = s.as_bytes();
    if b.len() != 26 {
        return None;
    }
    let mut n: u128 = 0;
    for (i, &c) in b.iter().enumerate() {
        let v = CROCKFORD.iter().position(|&x| x == c)? as u128;
        if i == 0 && v > 7 {
            return None; // would overflow 128 bits
        }
        n = (n << 5) | v;
    }
    Some(Uuid::from_u128(n))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_all_kinds() {
        for (i, k) in IdKind::ALL.into_iter().enumerate() {
            let id = PulseId::from_parts(k, 1_767_225_600_123 + i as u64, [i as u8; 10]);
            let w = id.to_wire();
            assert!(w.starts_with(&format!("{}_", k.prefix())));
            assert_eq!(w.len(), k.prefix().len() + 1 + 26);
            assert_eq!(PulseId::parse(&w).unwrap(), id);
            assert_eq!(PulseId::parse_kind(&w, k).unwrap(), id);
        }
    }

    #[test]
    fn known_mapping() {
        let u = Uuid::parse_str("0190a6c2-7e1b-7c3a-9d2e-5b1f0c9a4e77").unwrap();
        let id = PulseId::new(IdKind::User, u).unwrap();
        assert_eq!(id.to_wire(), "usr_01J2KC4ZGVFGX9TBJV3W69MKKQ");
        assert_eq!(
            PulseId::parse("usr_01J2KC4ZGVFGX9TBJV3W69MKKQ")
                .unwrap()
                .uuid,
            u
        );
    }

    #[test]
    fn rejects_non_canonical() {
        let w = PulseId::from_parts(IdKind::Post, 1, [7; 10]).to_wire();
        assert!(
            PulseId::parse(&w.to_lowercase()).is_err(),
            "lowercase rejected"
        );
        assert!(
            PulseId::parse_kind(&w, IdKind::Comment).is_err(),
            "wrong kind"
        );
        assert!(
            PulseId::parse("pst_8ZZZZZZZZZZZZZZZZZZZZZZZZZ").is_err(),
            "overflow"
        );
        assert!(
            PulseId::parse("pst_01J2KC4ZGVFGX9TBJV3W69MKKI").is_err(),
            "excluded letter"
        );
        assert!(
            PulseId::parse("xyz_01J2KC4ZGVFGX9TBJV3W69MKKQ").is_err(),
            "unknown prefix"
        );
        // UUIDv4 body is refused.
        let v4 = Uuid::parse_str("0190a6c2-7e1b-4c3a-9d2e-5b1f0c9a4e77").unwrap();
        assert!(PulseId::new(IdKind::User, v4).is_err());
        assert!(PulseId::parse(&format!("usr_{}", encode_base32(&v4))).is_err());
    }

    #[test]
    fn client_action_id_rules() {
        assert!(parse_client_action_id("0190a6c2-7e1b-7c3a-9d2e-5b1f0c9a4e77").is_ok());
        assert!(parse_client_action_id("0190A6C2-7E1B-7C3A-9D2E-5B1F0C9A4E77").is_err());
        assert!(parse_client_action_id("0190a6c27e1b7c3a9d2e5b1f0c9a4e77").is_err());
        assert!(parse_client_action_id("0190a6c2-7e1b-4c3a-9d2e-5b1f0c9a4e77").is_err());
    }
}
