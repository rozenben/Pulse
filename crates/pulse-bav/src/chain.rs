//! X.509 attestation chain validation against a trust profile's roots.
//!
//! The chain is `x5c = [leaf, intermediate…]` (root optional for pinned
//! roots). Each certificate must parse strictly, be within its validity
//! period at the BAV's clock, be signed by the next one (which must be a CA,
//! with path-length constraints honoured), carry no unknown critical
//! extension, and the last certificate must chain to a trusted root of the
//! right purpose: issued and signed by a configured root certificate, or
//! itself a self-signed root whose SPKI hash is pinned.

use x509_parser::certificate::X509Certificate;
use x509_parser::prelude::FromDer;

use crate::trust::{Anchor, TrustedRoot};
use pulse_core::encoding::sha256;

/// Upper bounds on untrusted input.
pub const MAX_CHAIN_LEN: usize = 5;
pub const MAX_CERT_LEN: usize = 8 * 1024;

const OID_BASIC_CONSTRAINTS: &str = "2.5.29.19";
const OID_KEY_USAGE: &str = "2.5.29.15";

fn parse(der: &[u8]) -> Result<X509Certificate<'_>, String> {
    if der.len() > MAX_CERT_LEN {
        return Err("certificate too large".into());
    }
    let (rest, c) = X509Certificate::from_der(der).map_err(|e| format!("bad certificate: {e}"))?;
    if !rest.is_empty() {
        return Err("trailing bytes after certificate".into());
    }
    Ok(c)
}

fn check_validity(c: &X509Certificate<'_>, now_s: i64, what: &str) -> Result<(), String> {
    let v = c.validity();
    if now_s < v.not_before.timestamp() || now_s > v.not_after.timestamp() {
        return Err(format!("{what} certificate outside its validity period"));
    }
    Ok(())
}

fn check_critical(c: &X509Certificate<'_>, what: &str) -> Result<(), String> {
    for e in c.extensions() {
        let oid = e.oid.to_id_string();
        if e.critical && oid != OID_BASIC_CONSTRAINTS && oid != OID_KEY_USAGE {
            return Err(format!("{what} has unknown critical extension {oid}"));
        }
    }
    Ok(())
}

/// `Some(path_len)` if the certificate is a CA allowed to sign certificates.
fn ca_info(c: &X509Certificate<'_>) -> Result<Option<Option<u32>>, String> {
    let bc = c
        .basic_constraints()
        .map_err(|e| format!("bad basicConstraints: {e}"))?;
    let Some(bc) = bc else { return Ok(None) };
    if !bc.value.ca {
        return Ok(None);
    }
    if let Ok(Some(ku)) = c.key_usage() {
        if !ku.value.key_cert_sign() {
            return Ok(None);
        }
    }
    Ok(Some(bc.value.path_len_constraint))
}

fn signed_by(child: &X509Certificate<'_>, issuer: &X509Certificate<'_>) -> Result<(), String> {
    if child.issuer().as_raw() != issuer.subject().as_raw() {
        return Err("issuer name does not match".into());
    }
    child
        .verify_signature(Some(issuer.public_key()))
        .map_err(|_| "certificate signature does not verify".to_string())
}

/// Validate `x5c` (leaf first) against `roots`; returns the matching root.
pub fn validate<'r>(
    x5c: &[Vec<u8>],
    roots: &[&'r TrustedRoot],
    now_s: i64,
) -> Result<&'r TrustedRoot, String> {
    if x5c.is_empty() || x5c.len() > MAX_CHAIN_LEN {
        return Err("certificate chain length out of bounds".into());
    }
    let certs: Vec<X509Certificate<'_>> = x5c.iter().map(|d| parse(d)).collect::<Result<_, _>>()?;
    // The leaf must not be a CA.
    if ca_info(&certs[0])?.is_some() {
        return Err("leaf certificate is a CA".into());
    }
    for (i, c) in certs.iter().enumerate() {
        let what = if i == 0 { "leaf" } else { "intermediate" };
        check_validity(c, now_s, what)?;
        check_critical(c, what)?;
    }
    // Each link: child signed by the next certificate, which is a CA whose
    // path length admits the CAs below it.
    for i in 0..certs.len() - 1 {
        let issuer = &certs[i + 1];
        let Some(path_len) = ca_info(issuer)? else {
            return Err("issuing certificate is not a CA".into());
        };
        let cas_below = i as u32; // CA certificates between issuer and leaf
        if path_len.is_some_and(|p| cas_below > p) {
            return Err("path length constraint violated".into());
        }
        signed_by(&certs[i], issuer)?;
    }
    let last = certs.last().expect("non-empty");
    for root in roots {
        match &root.anchor {
            Anchor::Cert(der) => {
                let Ok(rc) = parse(der) else { continue };
                if check_validity(&rc, now_s, "root").is_err()
                    || ca_info(&rc).ok().flatten().is_none()
                {
                    continue;
                }
                if signed_by(last, &rc).is_ok() {
                    return Ok(root);
                }
            }
            Anchor::Pin(pin) => {
                // The chain ends in the pinned, self-signed root itself.
                if certs.len() >= 2
                    && sha256(last.public_key().raw) == *pin
                    && ca_info(last)?.is_some()
                    && signed_by(last, last).is_ok()
                {
                    return Ok(root);
                }
            }
        }
    }
    Err("certificate chain does not lead to a trusted root".into())
}

/// The leaf certificate's SPKI DER.
pub fn leaf_spki(leaf_der: &[u8]) -> Result<Vec<u8>, String> {
    Ok(parse(leaf_der)?.public_key().raw.to_vec())
}

/// Value (`extnValue` contents) of the leaf extension `oid`, which must
/// appear exactly once and be non-critical.
pub fn leaf_extension(leaf_der: &[u8], oid: &str) -> Result<Option<Vec<u8>>, String> {
    let c = parse(leaf_der)?;
    let mut found = None;
    for e in c.extensions() {
        if e.oid.to_id_string() == oid {
            if found.is_some() {
                return Err(format!("duplicate extension {oid}"));
            }
            if e.critical {
                return Err(format!("extension {oid} must not be critical"));
            }
            found = Some(e.value.to_vec());
        }
    }
    Ok(found)
}

/// Organizational unit and version checks for WebAuthn `packed` leaves.
pub fn leaf_subject_ou(leaf_der: &[u8]) -> Result<(u32, Vec<String>), String> {
    let c = parse(leaf_der)?;
    let ous = c
        .subject()
        .iter_organizational_unit()
        .filter_map(|a| a.as_str().ok().map(str::to_string))
        .collect();
    Ok((c.version().0 + 1, ous))
}
