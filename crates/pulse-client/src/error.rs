//! Client errors.

/// Errors of the client engine. Verification failures of received messages
/// are not errors: they are [`crate::ItemOutcome::Dropped`] with a report.
#[derive(Debug, thiserror::Error)]
pub enum ClientError {
    /// The server answered with a problem+json error.
    #[error("server {status} {code}: {detail}")]
    Api {
        status: u16,
        code: String,
        detail: String,
    },
    #[error("transport: {0}")]
    Transport(String),
    #[error("local store: {0}")]
    Store(String),
    /// The ledger could not be verified or contradicts a pinned view.
    #[error("ledger {code}: {detail}")]
    Ledger { code: &'static str, detail: String },
    #[error(transparent)]
    Sim(#[from] pulse_sim::SimError),
    #[error(transparent)]
    Core(#[from] pulse_core::CoreError),
    #[error("{0}")]
    Invalid(String),
}

impl ClientError {
    /// Stable code (server code for API errors).
    pub fn code(&self) -> String {
        match self {
            ClientError::Api { code, .. } => code.clone(),
            ClientError::Transport(_) => "TRANSPORT".into(),
            ClientError::Store(_) => "STORE".into(),
            ClientError::Ledger { code, .. } => (*code).into(),
            ClientError::Sim(_) => "SIMULATOR".into(),
            ClientError::Core(_) => "CORE".into(),
            ClientError::Invalid(_) => "INVALID".into(),
        }
    }
}

impl From<rusqlite::Error> for ClientError {
    fn from(e: rusqlite::Error) -> Self {
        ClientError::Store(e.to_string())
    }
}

impl From<serde_json::Error> for ClientError {
    fn from(e: serde_json::Error) -> Self {
        ClientError::Invalid(format!("json: {e}"))
    }
}

pub type Result<T> = std::result::Result<T, ClientError>;

pub(crate) fn invalid<T>(m: impl Into<String>) -> Result<T> {
    Err(ClientError::Invalid(m.into()))
}
