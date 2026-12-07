//! Backend-agnostic Diesel integration: `FromSql` & `ToSql` are implemented for any backend that
//! supports the column's SQL type (`Text`, `Json` &, with the `diesel-jsonb` feature, `Jsonb`).

use std::fmt::Debug;

use diesel::{
    backend::Backend,
    deserialize::{self, FromSql},
    query_builder::bind_collector::RawBytesBindCollector,
    serialize::{self, Output, ToSql},
    sql_types,
};
use serde::{de::DeserializeOwned, Serialize};

use crate::{config::Config, EncryptedMessage};

impl<P: Debug + DeserializeOwned + Serialize, C: Config, DB: Backend> FromSql<sql_types::Text, DB>
    for EncryptedMessage<P, C>
where
    String: FromSql<sql_types::Text, DB>,
{
    fn from_sql(value: DB::RawValue<'_>) -> deserialize::Result<Self> {
        let text = <String as FromSql<sql_types::Text, DB>>::from_sql(value)?;

        Ok(serde_json::from_str(&text)?)
    }
}

// `ToSql` must bind a value that lives as long as `&self`, & some backends (SQLite) bind by
// reference, so the serialized JSON is cached on the message rather than built as a temporary.
impl<P: Debug + DeserializeOwned + Serialize, C: Config, DB: Backend> ToSql<sql_types::Text, DB>
    for EncryptedMessage<P, C>
where
    str: ToSql<sql_types::Text, DB>,
{
    fn to_sql<'b>(&'b self, out: &mut Output<'b, '_, DB>) -> serialize::Result {
        let text = match self.json_cache.0.get() {
            Some(text) => text,
            None => {
                let text = serde_json::to_string(self)?;
                self.json_cache.0.get_or_init(|| text)
            }
        };

        <str as ToSql<sql_types::Text, DB>>::to_sql(text, out)
    }
}

// JSON types are only supported by backends that write binds into a byte buffer, so the JSON can be
// serialized as a temporary & copied in through `Output::reborrow`.
macro_rules! impl_json_sql_type {
    ($sql_type:ty) => {
        impl<P: Debug + DeserializeOwned + Serialize, C: Config, DB: Backend> FromSql<$sql_type, DB>
            for EncryptedMessage<P, C>
        where
            serde_json::Value: FromSql<$sql_type, DB>,
        {
            fn from_sql(value: DB::RawValue<'_>) -> deserialize::Result<Self> {
                let json = <serde_json::Value as FromSql<$sql_type, DB>>::from_sql(value)?;

                Ok(serde_json::from_value(json)?)
            }
        }

        impl<P: Debug + DeserializeOwned + Serialize, C: Config, DB> ToSql<$sql_type, DB> for EncryptedMessage<P, C>
        where
            for<'c> DB: Backend<BindCollector<'c> = RawBytesBindCollector<DB>>,
            serde_json::Value: ToSql<$sql_type, DB>,
        {
            fn to_sql<'b>(&'b self, out: &mut Output<'b, '_, DB>) -> serialize::Result {
                let json = serde_json::to_value(self)?;

                <serde_json::Value as ToSql<$sql_type, DB>>::to_sql(&json, &mut out.reborrow())
            }
        }
    };
}

impl_json_sql_type!(sql_types::Json);

#[cfg(feature = "diesel-jsonb")]
impl_json_sql_type!(sql_types::Jsonb);
