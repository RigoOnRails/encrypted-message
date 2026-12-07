// Also covers `Jsonb` columns, which need the `diesel-jsonb` feature.
#![cfg(feature = "diesel-jsonb")]

mod schema;

use diesel::prelude::*;
use encrypted_message::{
    config::{Config, Secret},
    strategy::Randomized,
    EncryptedMessage,
};

#[derive(Debug, Default)]
struct EncryptionConfig;
impl Config for EncryptionConfig {
    type Strategy = Randomized;

    fn keys(&self) -> Vec<Secret<[u8; 32]>> {
        vec![(*b"uuOxfpWgRgIEo3dIrdo0hnHJHF1hntvW").into()]
    }
}

#[derive(Queryable, Selectable)]
#[diesel(table_name = schema::users)]
#[diesel(check_for_backend(diesel::pg::Pg))]
struct User {
    #[allow(dead_code)]
    id: i32,
    json: Option<EncryptedMessage<String, EncryptionConfig>>,
    jsonb: Option<EncryptedMessage<String, EncryptionConfig>>,
    text: Option<EncryptedMessage<String, EncryptionConfig>>,
}

#[derive(Insertable)]
#[diesel(table_name = schema::users)]
#[diesel(check_for_backend(diesel::pg::Pg))]
struct UserInsertable {
    json: Option<EncryptedMessage<String, EncryptionConfig>>,
    jsonb: Option<EncryptedMessage<String, EncryptionConfig>>,
    text: Option<EncryptedMessage<String, EncryptionConfig>>,
}

#[derive(AsChangeset)]
#[diesel(table_name = schema::users)]
#[diesel(check_for_backend(diesel::pg::Pg))]
struct UserChangeset {
    json: Option<Option<EncryptedMessage<String, EncryptionConfig>>>,
    jsonb: Option<Option<EncryptedMessage<String, EncryptionConfig>>>,
    text: Option<Option<EncryptedMessage<String, EncryptionConfig>>>,
}

#[test]
fn encrypted_message_works() {
    // Attempt to load environment variables from .env.test
    let _ = dotenvy::from_filename(".env.test");

    let database_url = dotenvy::var("POSTGRES_DATABASE_URL").expect("POSTGRES_DATABASE_URL must be set.");
    let mut connection = PgConnection::establish(&database_url).unwrap();

    // Create a new user.
    let user: User = diesel::insert_into(schema::users::table)
        .values(UserInsertable {
            json: Some(EncryptedMessage::encrypt("Very secret.".to_string()).unwrap()),
            jsonb: Some(EncryptedMessage::encrypt("Very secret, also binary.".to_string()).unwrap()),
            text: Some(EncryptedMessage::encrypt("Very secret, as text.".to_string()).unwrap()),
        })
        .get_result(&mut connection)
        .unwrap();

    // Decrypt the user's secrets.
    assert_eq!(user.json.as_ref().unwrap().decrypt().unwrap(), "Very secret.");
    assert_eq!(
        user.jsonb.as_ref().unwrap().decrypt().unwrap(),
        "Very secret, also binary."
    );
    assert_eq!(user.text.as_ref().unwrap().decrypt().unwrap(), "Very secret, as text.");
}
