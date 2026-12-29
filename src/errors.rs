//! Errors meant to be read by the person running ciphound.

use std::fmt;

pub type Result<T> = std::result::Result<T, CiphoundError>;

/// A problem the user can act on. `hint` says what to do next.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CiphoundError {
    /// The name of the problem, for a program.
    pub code: &'static str,
    pub message: String,
    pub hint: String,
}

impl CiphoundError {
    pub fn new(code: &'static str, message: impl Into<String>, hint: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            hint: hint.into(),
        }
    }

    /// Wrong options, or a word that means nothing.
    pub fn usage(message: impl Into<String>, hint: impl Into<String>) -> Self {
        Self::new("usage", message, hint)
    }
}

impl fmt::Display for CiphoundError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for CiphoundError {}
