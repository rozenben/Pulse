//! Prekey bundles (Key Directory responses) and their client-side
//! verification against the sender-independent device ledger.
//!
//! The server is not trusted to vouch for E2EE keys. A client accepts a
//! bundle only if, for a credential that is live in the verified ledger:
//!
//! 1. the bundle's identity key equals the ledgered identity key (which the
//!    ledger itself ties to the enrollment binding the ASK signed, §6.8);
//! 2. `identity_xsig` verifies under that identity key over the ledgered ASK
//!    public key (the identity key counter-signs the ASK);
//! 3. the signed prekey signature verifies under the identity key.
//!
//! One-time prekeys are unsigned (as in X3DH); a server that withholds or
//! substitutes one can only degrade forward secrecy of the first message,
//! not impersonate the device.

use serde::{Deserialize, Serialize};

use crate::encoding::b64url_decode;
use crate::enrollment::{
    ed_key, ed_verify, identity_xsig_message, signed_prekey_message, SignedPrekey,
};
use crate::error::{CoreError, Result};
use crate::ids::{IdKind, PulseId};
use crate::ledger::LedgerView;

use super::parse_x;

fn invalid<T>(msg: impl Into<String>) -> Result<T> {
    Err(CoreError::BundleInvalid(msg.into()))
}

/// An unsigned one-time prekey (X25519).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OneTimePrekey {
    pub key_id: u32,
    /// `"x25519:" + b64url(32 B)`.
    pub public: String,
}

/// A prekey bundle for one device (`GET /v1/users/{id}/prekey-bundles`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrekeyBundle {
    pub user_id: String,
    pub device_id: String,
    pub credential_id: String,
    /// `"ed25519:" + b64url(32 B)`.
    pub identity_key: String,
    /// b64url Ed25519 signature over `"PULSE-E2EE-XSIG-v1" ‖ 0x00 ‖ ASK SPKI`.
    pub identity_xsig: String,
    pub signed_prekey: SignedPrekey,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub one_time_prekey: Option<OneTimePrekey>,
}

/// A peer device as established from the verified ledger: the only identity
/// a session may be bound to (§7.3 check 5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerIdentity {
    pub user_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_id: Option<String>,
    pub credential_id: String,
    /// `"ed25519:" + b64url(32 B)`.
    pub identity_key: String,
}

impl PeerIdentity {
    /// The peer identity of a credential that is live in `view`.
    pub fn from_ledger(view: &LedgerView, credential_id: &str) -> Result<Self> {
        let Some(c) = view.credential(credential_id) else {
            return invalid(format!("{credential_id} is not in the ledger"));
        };
        if !c.is_live() {
            return invalid(format!("{credential_id} is not live in the ledger"));
        }
        let Some(ik) = c.identity_key.clone() else {
            return invalid(format!("{credential_id} has no ledgered identity key"));
        };
        Ok(PeerIdentity {
            user_id: view.user_id.clone(),
            device_id: c.device_id.clone(),
            credential_id: c.credential_id.clone(),
            identity_key: ik,
        })
    }
}

impl PrekeyBundle {
    /// Parse untrusted JSON strictly.
    pub fn parse_json(json: &str) -> Result<Self> {
        let v = crate::jcs::parse_strict(json)?;
        serde_json::from_value(v).map_err(|e| CoreError::BundleInvalid(e.to_string()))
    }

    /// Verify the bundle against the bundle owner's verified ledger and
    /// return the peer identity a session will be bound to.
    pub fn verify(&self, view: &LedgerView) -> Result<PeerIdentity> {
        PulseId::parse_kind(&self.user_id, IdKind::User)
            .map_err(|e| CoreError::BundleInvalid(e.to_string()))?;
        PulseId::parse_kind(&self.credential_id, IdKind::Credential)
            .map_err(|e| CoreError::BundleInvalid(e.to_string()))?;
        if self.user_id != view.user_id {
            return invalid("bundle user differs from the ledger's user");
        }
        let Some(c) = view.credential(&self.credential_id) else {
            return invalid("bundle credential is not in the ledger");
        };
        if !c.is_live() {
            return invalid("bundle credential is not live in the ledger");
        }
        if c.device_id.as_deref().is_some_and(|d| d != self.device_id) {
            return invalid("bundle device differs from the ledger");
        }
        if c.identity_key.as_deref() != Some(self.identity_key.as_str()) {
            return invalid("identity key is not the ledgered identity key");
        }
        let id = ed_key(&self.identity_key).map_err(|e| CoreError::BundleInvalid(e.to_string()))?;
        let ask_spki = b64url_decode(&c.public_key)?;
        let xsig = b64url_decode(&self.identity_xsig)?;
        ed_verify(&id, &identity_xsig_message(&ask_spki), &xsig).map_err(|_| {
            CoreError::BundleInvalid("identity key does not cross-sign the ledgered ASK".into())
        })?;
        let spk = &self.signed_prekey;
        let spk_pub = parse_x(&spk.public)?;
        ed_verify(
            &id,
            &signed_prekey_message(spk.key_id, &spk_pub),
            &b64url_decode(&spk.signature)?,
        )
        .map_err(|_| CoreError::BundleInvalid("signed prekey signature invalid".into()))?;
        if let Some(o) = &self.one_time_prekey {
            parse_x(&o.public)?;
        }
        Ok(PeerIdentity {
            user_id: self.user_id.clone(),
            device_id: Some(self.device_id.clone()),
            credential_id: self.credential_id.clone(),
            identity_key: self.identity_key.clone(),
        })
    }
}
