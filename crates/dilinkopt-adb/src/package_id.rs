//! Type-state `PackageId` injection barrier preventing shell/argument injection.

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::AdbError;

/// Validated Android package name guaranteed free of shell metacharacters.
///
/// Only accepts `"android"` or valid ASCII package identifiers of the form
/// `[a-zA-Z][a-zA-Z0-9_]*(\.[a-zA-Z][a-zA-Z0-9_]*)+`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct PackageId(String);

impl PackageId {
    /// Maximum allowed Android package name length in bytes.
    pub const MAX_LEN: usize = 255;

    /// Fail-closed constructor validating an Android package identifier.
    ///
    /// Strictly rejects empty strings, non-ASCII characters, whitespace, control
    /// characters (`\n`, `\r`, `\0`), and all shell metacharacters (`; | & $ \` > < ' " ( )`).
    pub fn new(raw: &str) -> Result<Self, AdbError> {
        if raw.is_empty() || raw.len() > Self::MAX_LEN {
            return Err(AdbError::PolicyRejected(format!(
                "invalid package id length: {}",
                raw.len()
            )));
        }
        if !raw.is_ascii() {
            return Err(AdbError::PolicyRejected(
                "package id must be pure ASCII".to_owned(),
            ));
        }
        if raw == "android" {
            return Ok(Self(raw.to_owned()));
        }

        // Reject any dangerous characters explicitly up front.
        for b in raw.bytes() {
            if !(b.is_ascii_alphanumeric() || b == b'.' || b == b'_') {
                return Err(AdbError::PolicyRejected(format!(
                    "package id contains forbidden character: 0x{b:02x}"
                )));
            }
        }

        let mut segment_count = 0usize;
        for seg in raw.split('.') {
            if seg.is_empty() {
                return Err(AdbError::PolicyRejected(
                    "package id contains empty segment".to_owned(),
                ));
            }
            let first = seg.bytes().next().unwrap_or(0);
            if !first.is_ascii_alphabetic() {
                return Err(AdbError::PolicyRejected(
                    "each package id segment must start with an ASCII letter".to_owned(),
                ));
            }
            segment_count = segment_count.saturating_add(1);
        }

        if segment_count < 2 {
            return Err(AdbError::PolicyRejected(
                "package id must have at least two dot-separated segments (or be \"android\")"
                    .to_owned(),
            ));
        }

        Ok(Self(raw.to_owned()))
    }

    /// Returns the validated package identifier as `&str`.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for PackageId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl AsRef<str> for PackageId {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for PackageId {
    type Error = AdbError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::new(&value)
    }
}

impl From<PackageId> for String {
    fn from(value: PackageId) -> Self {
        value.0
    }
}
