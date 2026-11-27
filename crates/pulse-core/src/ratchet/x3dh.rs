//! X3DH key agreement (Signal X3DH spec, §3) over a verified bundle.
//!
//! The identity key is the device's Ed25519 E2EE identity key (§6.8; the
//! one the ledger records); for DH it is converted to X25519 (RFC 8032
//! expanded scalar / birational map), as libsodium's
//! `crypto_sign_ed25519_*_to_curve25519` does.

use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

use crate::error::Result;

use super::bundle::{PeerIdentity, PrekeyBundle};
use super::{
    dh, hkdf, identity_dh_public, identity_dh_secret, identity_public, parse_ed, parse_x,
    ratchet_err, x25519_public, x_tag, Key32, DOMAIN_AD, INFO_X3DH,
};
use crate::enrollment::tagged_key;

/// Sent with every message until the initiator has received a reply, so the
/// responder can build the session from any of the first messages
/// (out-of-order delivery).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrekeyHeader {
    /// Initiator identity key, `ed25519:…`.
    pub ik: String,
    /// Initiator ephemeral (base) key, `x25519:…`.
    pub ek: String,
    pub spk_id: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub opk_id: Option<u32>,
    pub sender_credential_id: String,
    pub recipient_credential_id: String,
}

/// Associated data binding both identities and both credentials.
pub(crate) fn associated_data(
    ik_init: &[u8; 32],
    ik_resp: &[u8; 32],
    cred_init: &str,
    cred_resp: &str,
) -> Vec<u8> {
    let mut ad = DOMAIN_AD.to_vec();
    ad.extend_from_slice(ik_init);
    ad.extend_from_slice(ik_resp);
    for c in [cred_init, cred_resp] {
        ad.push(c.len() as u8);
        ad.extend_from_slice(c.as_bytes());
    }
    ad
}

fn derive_sk(dhs: &[[u8; 32]]) -> Key32 {
    let mut ikm = vec![0xFFu8; 32];
    for d in dhs {
        ikm.extend_from_slice(d);
    }
    let mut sk = [0u8; 32];
    hkdf(&[0u8; 32], &ikm, INFO_X3DH, &mut sk);
    ikm.zeroize();
    Key32(sk)
}

/// Initiator output.
pub struct Initiated {
    pub sk: Key32,
    pub ad: Vec<u8>,
    pub header: PrekeyHeader,
    /// The responder's signed prekey: the initiator's first `DHr`.
    pub spk_pub: [u8; 32],
}

/// Run X3DH as the initiator. `bundle` must already have been verified
/// against the ledger (`PrekeyBundle::verify`), yielding `peer`.
pub fn initiate(
    own_ik_seed: &[u8; 32],
    own_credential_id: &str,
    bundle: &PrekeyBundle,
    peer: &PeerIdentity,
) -> Result<Initiated> {
    if bundle.identity_key != peer.identity_key || bundle.credential_id != peer.credential_id {
        return ratchet_err("bundle does not belong to the verified peer");
    }
    let ik_b = parse_ed(&bundle.identity_key)?;
    let ik_b_x = identity_dh_public(&ik_b)?;
    let spk_b = parse_x(&bundle.signed_prekey.public)?;
    let ik_a_x = identity_dh_secret(own_ik_seed);
    let ek = Key32::random();
    let mut parts = vec![
        dh(&ik_a_x, &spk_b)?,
        dh(&ek.0, &ik_b_x)?,
        dh(&ek.0, &spk_b)?,
    ];
    let mut opk_id = None;
    if let Some(o) = &bundle.one_time_prekey {
        parts.push(dh(&ek.0, &parse_x(&o.public)?)?);
        opk_id = Some(o.key_id);
    }
    let sk = derive_sk(&parts);
    parts.iter_mut().for_each(|p| p.zeroize());
    let ik_a = identity_public(own_ik_seed);
    Ok(Initiated {
        sk,
        ad: associated_data(&ik_a, &ik_b, own_credential_id, &peer.credential_id),
        header: PrekeyHeader {
            ik: tagged_key("ed25519", &ik_a),
            ek: x_tag(&x25519_public(&ek.0)),
            spk_id: bundle.signed_prekey.key_id,
            opk_id,
            sender_credential_id: own_credential_id.to_string(),
            recipient_credential_id: peer.credential_id.clone(),
        },
        spk_pub: spk_b,
    })
}

/// Run X3DH as the responder. The caller looked up the prekey secrets named
/// by the header and checked that the header's identity is `peer` (from the
/// sender's verified ledger).
pub fn respond(
    own_ik_seed: &[u8; 32],
    own_credential_id: &str,
    spk_secret: &[u8; 32],
    opk_secret: Option<&[u8; 32]>,
    header: &PrekeyHeader,
    peer: &PeerIdentity,
) -> Result<(Key32, Vec<u8>)> {
    if header.ik != peer.identity_key || header.sender_credential_id != peer.credential_id {
        return ratchet_err("prekey message identity is not the sender's ledgered identity");
    }
    if header.recipient_credential_id != own_credential_id {
        return ratchet_err("prekey message is addressed to another credential");
    }
    if header.opk_id.is_some() != opk_secret.is_some() {
        return ratchet_err("one-time prekey unavailable");
    }
    let ik_a = parse_ed(&header.ik)?;
    let ik_a_x = identity_dh_public(&ik_a)?;
    let ek_a = parse_x(&header.ek)?;
    let ik_b_x = identity_dh_secret(own_ik_seed);
    let mut parts = vec![
        dh(spk_secret, &ik_a_x)?,
        dh(&ik_b_x, &ek_a)?,
        dh(spk_secret, &ek_a)?,
    ];
    if let Some(o) = opk_secret {
        parts.push(dh(o, &ek_a)?);
    }
    let sk = derive_sk(&parts);
    parts.iter_mut().for_each(|p| p.zeroize());
    let ik_b = identity_public(own_ik_seed);
    Ok((
        sk,
        associated_data(&ik_a, &ik_b, &peer.credential_id, own_credential_id),
    ))
}
