//! Backend-agnostic Diesel integration.
//!
//! `FromSql` & `ToSql` are implemented for any backend that can read & write the underlying
//! SQL type (`Text`, `Json` &, with the `diesel-postgres` feature, `Jsonb`), so enabling the
//! `diesel` feature is all that's required, regardless of the database in use.

use std::{fmt::Debug, sync::OnceLock};

use diesel::{
    backend::Backend,
    deserialize::{self, FromSql},
    serialize::{self, Output, ToSql},
    sql_types,
};
use serde::{de::DeserializeOwned, Serialize};

use crate::{config::Config, integrations::SerializationCache, EncryptedMessage};

/// Returns the cached value, serializing it first if needed.
fn get_or_serialize<T>(
    cell: &OnceLock<T>,
    serialize: impl FnOnce() -> serde_json::Result<T>,
) -> serde_json::Result<&T> {
    if let Some(value) = cell.get() {
        return Ok(value);
    }

    let value = serialize()?;
    Ok(cell.get_or_init(|| value))
}

impl SerializationCache {
    fn text(&self, message: &impl Serialize) -> serde_json::Result<&str> {
        get_or_serialize(&self.text, || serde_json::to_string(message)).map(String::as_str)
    }

    fn json(&self, message: &impl Serialize) -> serde_json::Result<&serde_json::Value> {
        get_or_serialize(&self.json, || serde_json::to_value(message))
    }
}

impl<P, C, DB> FromSql<sql_types::Text, DB> for EncryptedMessage<P, C>
where
    P: Debug + DeserializeOwned + Serialize,
    C: Config,
    DB: Backend,
    String: FromSql<sql_types::Text, DB>,
{
    fn from_sql(value: DB::RawValue<'_>) -> deserialize::Result<Self> {
        let text = <String as FromSql<sql_types::Text, DB>>::from_sql(value)?;

        Ok(serde_json::from_str(&text)?)
    }
}

impl<P, C, DB> ToSql<sql_types::Text, DB> for EncryptedMessage<P, C>
where
    P: Debug + DeserializeOwned + Serialize,
    C: Config,
    DB: Backend,
    str: ToSql<sql_types::Text, DB>,
{
    fn to_sql<'b>(&'b self, out: &mut Output<'b, '_, DB>) -> serialize::Result {
        let text = self.serialization_cache.text(self)?;

        <str as ToSql<sql_types::Text, DB>>::to_sql(text, out)
    }
}

macro_rules! impl_json_sql_type {
    ($sql_type:ty) => {
        impl<P, C, DB> FromSql<$sql_type, DB> for EncryptedMessage<P, C>
        where
            P: Debug + DeserializeOwned + Serialize,
            C: Config,
            DB: Backend,
            serde_json::Value: FromSql<$sql_type, DB>,
        {
            fn from_sql(value: DB::RawValue<'_>) -> deserialize::Result<Self> {
                let json = <serde_json::Value as FromSql<$sql_type, DB>>::from_sql(value)?;

                Ok(serde_json::from_value(json)?)
            }
        }

        impl<P, C, DB> ToSql<$sql_type, DB> for EncryptedMessage<P, C>
        where
            P: Debug + DeserializeOwned + Serialize,
            C: Config,
            DB: Backend,
            serde_json::Value: ToSql<$sql_type, DB>,
        {
            fn to_sql<'b>(&'b self, out: &mut Output<'b, '_, DB>) -> serialize::Result {
                let json = self.serialization_cache.json(self)?;

                <serde_json::Value as ToSql<$sql_type, DB>>::to_sql(json, out)
            }
        }
    };
}

impl_json_sql_type!(sql_types::Json);

#[cfg(feature = "diesel-postgres")]
impl_json_sql_type!(sql_types::Jsonb);

#[cfg(test)]
mod tests {
    use super::*;

    use crate::testing::TestConfigDeterministic;

    #[test]
    fn serialization_cache_matches_serde_and_is_ignored_by_eq() {
        let message =
            EncryptedMessage::<String, TestConfigDeterministic>::encrypt("rigo does pretty codes".to_string()).unwrap();
        let fresh =
            EncryptedMessage::<String, TestConfigDeterministic>::encrypt("rigo does pretty codes".to_string()).unwrap();

        let text = message.serialization_cache.text(&message).unwrap();
        assert_eq!(text, serde_json::to_string(&fresh).unwrap());

        let json = message.serialization_cache.json(&message).unwrap();
        assert_eq!(json, &serde_json::to_value(&fresh).unwrap());

        // A filled cache doesn't make otherwise-identical messages unequal.
        assert_eq!(message, fresh);
    }
}
