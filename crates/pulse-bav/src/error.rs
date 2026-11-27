//! Typed BAV errors with the stable API codes of DESIGN §11 / digest §11.

use std::fmt;

/// Stable error codes the BAV can return. Each maps to one HTTP status.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Code {
    AssertionMalformed,
    SessionInvalid,
    CredentialUnknown,
    CredentialRevoked,
    CredentialOnHold,
    ProbationRestricted,
    RoleNotPermitted,
    AttestationRejected,
    AccountFrozen,
    AssertionActionMismatch,
    AssertionPayloadMismatch,
    ChallengeUnknown,
    ChallengeExpired,
    ChallengeAlreadyUsed,
    AssertionClockSkew,
    AssertionSignatureInvalid,
    AssertionUvMissing,
    AssertionCounterRegression,
    ClientActionIdReused,
    RateLimited,
    BavUnavailable,
    CallerUnauthorized,
    NotFound,
    GraceNotActive,
    GraceLimitReached,
    GraceChainBroken,
    GracePolicyChanged,
    GraceExpired,
    ForbiddenTarget,
    PayloadTooLarge,
}

impl Code {
    /// Wire code.
    pub fn as_str(self) -> &'static str {
        use Code::*;
        match self {
            AssertionMalformed => "ASSERTION_MALFORMED",
            SessionInvalid => "SESSION_INVALID",
            CredentialUnknown => "CREDENTIAL_UNKNOWN",
            CredentialRevoked => "CREDENTIAL_REVOKED",
            CredentialOnHold => "CREDENTIAL_ON_HOLD",
            ProbationRestricted => "PROBATION_RESTRICTED",
            RoleNotPermitted => "ROLE_NOT_PERMITTED",
            AttestationRejected => "ATTESTATION_REJECTED",
            AccountFrozen => "ACCOUNT_FROZEN",
            AssertionActionMismatch => "ASSERTION_ACTION_MISMATCH",
            AssertionPayloadMismatch => "ASSERTION_PAYLOAD_MISMATCH",
            ChallengeUnknown => "CHALLENGE_UNKNOWN",
            ChallengeExpired => "CHALLENGE_EXPIRED",
            ChallengeAlreadyUsed => "CHALLENGE_ALREADY_USED",
            AssertionClockSkew => "ASSERTION_CLOCK_SKEW",
            AssertionSignatureInvalid => "ASSERTION_SIGNATURE_INVALID",
            AssertionUvMissing => "ASSERTION_UV_MISSING",
            AssertionCounterRegression => "ASSERTION_COUNTER_REGRESSION",
            ClientActionIdReused => "CLIENT_ACTION_ID_REUSED",
            RateLimited => "RATE_LIMITED",
            BavUnavailable => "BAV_UNAVAILABLE",
            CallerUnauthorized => "CALLER_UNAUTHORIZED",
            NotFound => "NOT_FOUND",
            GraceNotActive => "GRACE_NOT_ACTIVE",
            GraceLimitReached => "GRACE_LIMIT_REACHED",
            GraceChainBroken => "GRACE_CHAIN_BROKEN",
            GracePolicyChanged => "GRACE_POLICY_CHANGED",
            GraceExpired => "GRACE_EXPIRED",
            ForbiddenTarget => "FORBIDDEN_TARGET",
            PayloadTooLarge => "PAYLOAD_TOO_LARGE",
        }
    }

    /// HTTP status.
    pub fn status(self) -> u16 {
        use Code::*;
        match self {
            AssertionMalformed | AssertionClockSkew => 400,
            SessionInvalid | CallerUnauthorized => 401,
            CredentialUnknown
            | CredentialRevoked
            | CredentialOnHold
            | ProbationRestricted
            | RoleNotPermitted
            | AttestationRejected
            | AssertionActionMismatch
            | AssertionSignatureInvalid
            | AssertionUvMissing
            | AssertionCounterRegression
            | ForbiddenTarget => 403,
            ChallengeUnknown | NotFound => 404,
            ChallengeAlreadyUsed | ClientActionIdReused | GraceNotActive | GraceLimitReached
            | GraceChainBroken | GracePolicyChanged => 409,
            ChallengeExpired | GraceExpired => 410,
            PayloadTooLarge => 413,
            AssertionPayloadMismatch => 422,
            AccountFrozen => 423,
            RateLimited => 429,
            BavUnavailable => 503,
        }
    }
}

impl fmt::Display for Code {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A typed rejection. `detail` is safe to log: it never contains secrets,
/// signatures or content (INV-43).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BavError {
    pub code: Code,
    pub detail: String,
}

impl BavError {
    pub fn new(code: Code, detail: impl Into<String>) -> Self {
        // Serde errors enumerate envelope field names ("expected one of …");
        // strip that suffix so audit details never echo envelope structure.
        let mut detail: String = detail.into();
        if let Some(i) = detail.find(", expected one of") {
            detail.truncate(i);
        }
        BavError { code, detail }
    }

    /// Infrastructure failure: fail closed (INV-2).
    pub fn unavailable(what: impl fmt::Display) -> Self {
        BavError::new(
            Code::BavUnavailable,
            format!("dependency unavailable: {what}"),
        )
    }
}

impl fmt::Display for BavError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.detail)
    }
}

impl std::error::Error for BavError {}

impl From<pulse_core::CoreError> for BavError {
    fn from(e: pulse_core::CoreError) -> Self {
        let code = match e.api_code() {
            "ASSERTION_SIGNATURE_INVALID" => Code::AssertionSignatureInvalid,
            _ => Code::AssertionMalformed,
        };
        BavError::new(code, e.to_string())
    }
}

impl From<postgres::Error> for BavError {
    fn from(e: postgres::Error) -> Self {
        BavError::unavailable(format_args!("postgres: {e}"))
    }
}

impl From<r2d2::Error> for BavError {
    fn from(e: r2d2::Error) -> Self {
        BavError::unavailable(format_args!("pool: {e}"))
    }
}

impl From<redis::RedisError> for BavError {
    fn from(e: redis::RedisError) -> Self {
        BavError::unavailable(format_args!("redis: {e}"))
    }
}

/// Result alias.
pub type BavResult<T> = Result<T, BavError>;
