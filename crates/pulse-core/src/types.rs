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
    /// The eight gated action types (D-23).
    ActionType {
        MessageSend => "MESSAGE_SEND",
        MessageSendGrace => "MESSAGE_SEND_GRACE",
        PostCreate => "POST_CREATE",
        PostEdit => "POST_EDIT",
        CommentCreate => "COMMENT_CREATE",
        ReactionSet => "REACTION_SET",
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
    /// Target types. The first seven are the action targets of digest §3.2;
    /// the remainder are used only by management assertions.
    TargetType {
        Conversation => "conversation",
        Timeline => "timeline",
        Group => "group",
        Page => "page",
        Post => "post",
        Comment => "comment",
        Call => "call",
        User => "user",
        Credential => "credential",
        Device => "device",
        Onboarding => "onboarding",
        LinkSession => "link_session",
    }
);

impl TargetType {
    /// The id prefix a target of this type must carry. A timeline is a
    /// user's own timeline, so its id is a `usr_` id.
    pub fn id_kind(self) -> IdKind {
        match self {
            TargetType::Conversation => IdKind::Conversation,
            TargetType::Timeline | TargetType::User => IdKind::User,
            TargetType::Group => IdKind::Group,
            TargetType::Page => IdKind::Page,
            TargetType::Post => IdKind::Post,
            TargetType::Comment => IdKind::Comment,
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
            ActionType::PostCreate => &[Timeline, Group, Page],
            ActionType::PostEdit => &[Post],
            ActionType::CommentCreate | ActionType::ReactionSet => &[Post, Comment],
            ActionType::CallAnswer => &[Call],
        }
    }

    /// Whether this type may appear as a batch item (§5.4).
    pub fn batchable(self) -> bool {
        matches!(self, ActionType::ReactionSet | ActionType::MessageSend)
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
