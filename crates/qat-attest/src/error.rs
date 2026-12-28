use std::fmt;

/// Error type used for trust-key loading, token structure, claims decoding
/// and binding checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttestError {
    message: String,
}

impl AttestError {
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }

    pub fn message(&self) -> &str {
        &self.message
    }
}

impl fmt::Display for AttestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for AttestError {}

pub type Result<T> = std::result::Result<T, AttestError>;
