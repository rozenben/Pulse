//! Action types, management types and targets (digest §2, §3.2).

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::error::{CoreError, Result};
use crate::ids::{IdKind, PulseId};

macro_rules! string_enum {
    ($(#[$m:meta])* $name:ident { $($var:ident => $s:literal),+ $(,)? }) => {
        $(#[$m])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
        pub enum $name { $(#[serde(rename = $s)] $var),+ }

        impl $name {
            /// All variants.
            pub const ALL: &'static [$name] = &[$($name::$var),+];
            /// Wire string.
            pub fn as_str(self) -> &'static str { match self { $($name::$var => $s),+ } }
        }
        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str(self.as_str()) }
        }
        impl FromStr for $name {
            type Err = CoreError;
            fn from_str(s: &str) -> Result<Self> {
                match s { $($s => Ok($name::$var),)+
                    _ => Err(CoreError::Malformed(format!("unknown {} {s:?}", stringify!($name)))) }
            }
        }
    };
}

string_enum!(
    /// The four gated action types (DESIGN Revision 3 removed the social feed).
    ActionType {
        MessageSend => "MESSAGE_SEND",
        MessageSendGrace => "MESSAGE_SEND_GRACE",
        CallPlace => "CALL_PLACE",
        CallAnswer => "CALL_ANSWER",
    }
);

string_enum!(
    /// Management assertion types (digest §2.2, D-18).
    MgmtType {
        DeviceLink => "DEVICE_LINK",
        PrimaryTransfer => "PRIMARY_TRANSFER",
        PrimarySponsor => "PRIMARY_SPONSOR",
        DeviceRevoke => "DEVICE_REVOKE",
        OnboardingVeto => "ONBOARDING_VETO",
        ReenrollGrant => "REENROLL_GRANT",
        RecoveryAttest => "RECOVERY_ATTEST",
        Unfreeze => "UNFREEZE",
        GracePolicySet => "GRACE_POLICY_SET",
        CallModify => "CALL_MODIFY",
        GroupChange => "GROUP_CHANGE",
        HandleChange => "HANDLE_CHANGE",
        RecoveryContactsSet => "RECOVERY_CONTACTS_SET",
        StrictModeSet => "STRICT_MODE_SET",
    }
);

string_enum!(
    /// Target types. The first three are the action targets;
    /// the remainder are used only by management assertions.
    TargetType {
        Conversation => "conversation",
        Group => "group",
        Call => "call",
        User => "user",
        Credential => "credential",
        Device => "device",
        Onboarding => "onboarding",
        LinkSession => "link_session",
    }
);

impl TargetType {
    /// The id prefix a target of this type must carry.
    pub fn id_kind(self) -> IdKind {
        match self {
            TargetType::Conversation => IdKind::Conversation,
            TargetType::User => IdKind::User,
            TargetType::Group => IdKind::Group,
            TargetType::Call => IdKind::Call,
            TargetType::Credential => IdKind::Credential,
            TargetType::Device => IdKind::Device,
            TargetType::Onboarding => IdKind::Onboarding,
            TargetType::LinkSession => IdKind::LinkSession,
        }
    }
}

impl ActionType {
    /// Target types allowed for this action (DESIGN §4.4 / §11.2 / §18).
    pub fn allowed_targets(self) -> &'static [TargetType] {
        use TargetType::*;
        match self {
            ActionType::MessageSend | ActionType::MessageSendGrace | ActionType::CallPlace => {
                &[Conversation]
            }
            ActionType::CallAnswer => &[Call],
        }
    }

    /// Whether this type may appear as a batch item (§5.4).
    pub fn batchable(self) -> bool {
        matches!(self, ActionType::MessageSend)
    }
}

/// `{ "type": …, "id": … }`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Target {
    #[serde(rename = "type")]
    pub kind: TargetType,
    pub id: String,
}

impl Target {
    /// Build a target, checking the id prefix matches the type.
    pub fn new(kind: TargetType, id: impl Into<String>) -> Result<Self> {
        let t = Target {
            kind,
            id: id.into(),
        };
        t.validate()?;
        Ok(t)
    }

    /// Check the id is a canonical prefixed id of the right kind.
    pub fn validate(&self) -> Result<()> {
        PulseId::parse_kind(&self.id, self.kind.id_kind()).map(|_| ())
    }
}
