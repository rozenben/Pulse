//! The recipient's own incoming grace policy (§5.6.2, §5.6.7).
//!
//! Each device keeps its own copy of the user's incoming policy and checks
//! every grant it receives against that copy, never against the server's
//! claim (a compromised server forwarding a looser grant is not rendered).
//!
//! Sync rule (stricter reading, see `docs/DEVIATIONS.md`): values this
//! device signed are the base (per-chat overrides the default). A value
//! reported by the server is kept apart as a per-chat overlay that can only
//! tighten: the effective policy is the stricter of the two. A loosening
//! takes effect on a device only when that device signs it itself
//! (`set_incoming_policy`).

use pulse_core::types::{MgmtType, Target, TargetType};
use pulse_sim::requests::SingleRequest;
use serde_json::{json, Value};

use crate::api::{Api, PolicySource};
use crate::engine::Client;
use crate::error::{invalid, Result};
use crate::grace::SETTING_ALWAYS_VERIFY;
use crate::store_grace::LocalPolicy;

/// Policy limits (§5.6.2): x in 15..=120 with y in 1..=10, or Off (0, 0).
pub fn valid_values(x: u32, y: u32) -> bool {
    (x == 0 && y == 0) || ((15..=120).contains(&x) && (1..=10).contains(&y))
}

impl<A: Api> Client<A> {
    /// Pull the server's view of the own policy for a chat and record it
    /// as a tighten-only overlay for that chat. A report is used only if it
    /// is tighter than the effective local policy and not older than this
    /// device's own signature in scope; it never replaces a signed value,
    /// so it cannot stand in for a per-chat policy over a default signed
    /// later. Returns the effective policy.
    pub fn sync_policy(&mut self, conversation_id: &str) -> Result<LocalPolicy> {
        let info = self.api.grace_info(conversation_id)?;
        let base = self.store.signed_policy(conversation_id)?;
        let local = self.store.effective_policy(conversation_id)?;
        if let Some(own) = info.own_policy {
            let reported = LocalPolicy {
                x: own.x,
                y: own.y,
                policy_version: own.policy_version,
            };
            if valid_values(reported.x, reported.y)
                && reported.policy_version >= base.policy_version
            {
                let tight = local.stricter(&reported);
                if (tight.x, tight.y) != (local.x, local.y) {
                    let overlay = LocalPolicy {
                        policy_version: reported.policy_version,
                        ..tight
                    };
                    let from_default = own.scope == PolicySource::Default;
                    self.store
                        .set_synced_policy(conversation_id, &overlay, from_default)?;
                    return self.store.effective_policy(conversation_id);
                }
            }
        }
        Ok(local)
    }

    /// Sign and submit a `GRACE_POLICY_SET` (one biometric prompt) for a
    /// chat (`Some(conversation_id)`) or the account default (`None`),
    /// then update the local copy. Any change ends live chains.
    pub fn set_incoming_policy(
        &mut self,
        conversation_id: Option<&str>,
        x: u32,
        y: u32,
        biometric_ok: bool,
    ) -> Result<Value> {
        if !valid_values(x, y) {
            return invalid("x must be 15..120 with y 1..10, or x = y = 0 (Off)");
        }
        let (me_user, _, _) = self.me();
        let mut head = self.store.policy_head()?;
        if let Some(c) = conversation_id {
            if let Ok(info) = self.api.grace_info(c) {
                if let Some(own) = info.own_policy {
                    head = head.max(own.policy_version);
                }
            }
        }
        let version = head + 1;
        let scope = conversation_id.unwrap_or("default");
        let hash = pulse_core::content::grace_policy_set(conversation_id, x, y, version)?;
        let target = match conversation_id {
            Some(c) => Target::new(TargetType::Conversation, c)?,
            None => Target::new(TargetType::User, me_user.as_str())?,
        };
        let ch = self.api.challenge(MgmtType::GracePolicySet.as_str())?;
        let now = self.api.now_ms();
        let signed = self.device.sign_mgmt(
            &SingleRequest {
                action_type: None,
                mgmt_type: Some(MgmtType::GracePolicySet),
                target,
                content_hash: hash.to_wire(),
                challenge_id: ch.challenge_id,
                challenge: ch.challenge,
                client_action_id: None,
                client_ts: Some(now),
                grace: None,
                force_seq: None,
            },
            biometric_ok,
            now,
        )?;
        self.persist_device()?;
        let body = json!({
            "scope": scope, "x": x, "y": y, "policy_version": version,
            "action_assertion": serde_json::to_value(&signed.envelope)?,
        });
        let resp = self.api.set_grace_policy(&body)?;
        self.store.set_policy(
            scope,
            &LocalPolicy {
                x,
                y,
                policy_version: version,
            },
        )?;
        match conversation_id {
            Some(c) => self.store.end_conversation_chains(c, "policy_changed")?,
            None => {
                for c in self.store.open_chain_conversations()? {
                    if self.store.policy(&c)?.is_none() {
                        self.store.end_conversation_chains(&c, "policy_changed")?;
                    }
                }
            }
        }
        // Our own outgoing chain is stale too (every change bumps the version).
        self.end_local_chain("policy_changed");
        Ok(resp)
    }

    /// "Require verification" on a chat: incoming grace Off for this chat
    /// (signed), and every open chain from the peer ends locally at once.
    pub fn require_verification(
        &mut self,
        conversation_id: &str,
        biometric_ok: bool,
    ) -> Result<Value> {
        self.set_incoming_policy(Some(conversation_id), 0, 0, biometric_ok)
    }

    /// "Always verify my messages": never ask for a grant (local setting).
    pub fn set_always_verify(&mut self, on: bool) -> Result<()> {
        self.store
            .set_setting(SETTING_ALWAYS_VERIFY, if on { "1" } else { "0" })?;
        if on {
            self.end_grace_now();
        }
        Ok(())
    }
}
