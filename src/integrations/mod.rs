#[cfg(feature = "diesel")]
mod diesel;

use std::sync::OnceLock;

/// The message serialized as a JSON string, cached for integrations that need to borrow it for as
/// long as the message itself (Diesel's `ToSql` for `Text` columns). Ignored when comparing messages.
#[derive(Debug, Default)]
pub(crate) struct JsonCache(#[cfg_attr(not(feature = "diesel"), allow(dead_code))] OnceLock<String>);

impl PartialEq for JsonCache {
    fn eq(&self, _: &Self) -> bool {
        true
    }
}

impl Eq for JsonCache {}
