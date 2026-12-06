#[cfg(feature = "diesel")]
mod diesel;

use std::fmt::Debug;

/// Lazily-filled serialized forms of an [`EncryptedMessage`](crate::EncryptedMessage).
///
/// Database integrations need to hand out values that live as long as the message itself
/// (e.g. Diesel's `ToSql`), so the serialized form is cached on the message on first use.
/// The cache is derived data: it's ignored when comparing messages & isn't serialized.
#[derive(Default)]
pub(crate) struct SerializationCache {
    #[cfg(feature = "diesel")]
    text: std::sync::OnceLock<String>,

    #[cfg(feature = "diesel")]
    json: std::sync::OnceLock<serde_json::Value>,
}

impl Debug for SerializationCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SerializationCache").finish_non_exhaustive()
    }
}

impl PartialEq for SerializationCache {
    fn eq(&self, _: &Self) -> bool {
        true
    }
}

impl Eq for SerializationCache {}
