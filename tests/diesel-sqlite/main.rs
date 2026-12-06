#![cfg(all(feature = "diesel", feature = "diesel-sqlite"))]

mod schema;

use diesel::{connection::SimpleConnection, prelude::*};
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
#[diesel(check_for_backend(diesel::sqlite::Sqlite))]
struct User {
    id: i32,
    text: Option<EncryptedMessage<String, EncryptionConfig>>,
}

#[derive(Insertable)]
#[diesel(table_name = schema::users)]
#[diesel(check_for_backend(diesel::sqlite::Sqlite))]
struct UserInsertable {
    text: Option<EncryptedMessage<String, EncryptionConfig>>,
}

#[derive(AsChangeset)]
#[diesel(table_name = schema::users)]
#[diesel(check_for_backend(diesel::sqlite::Sqlite))]
struct UserChangeset {
    text: Option<Option<EncryptedMessage<String, EncryptionConfig>>>,
}

fn establish_connection() -> SqliteConnection {
    let mut connection = SqliteConnection::establish(":memory:").unwrap();
    connection
        .batch_execute("CREATE TABLE users (id INTEGER NOT NULL PRIMARY KEY AUTOINCREMENT, text TEXT)")
        .unwrap();

    connection
}

#[test]
fn encrypted_message_works() {
    let mut connection = establish_connection();

    // Create a new user.
    diesel::insert_into(schema::users::table)
        .values(UserInsertable {
            text: Some(EncryptedMessage::encrypt("Very secret.".to_string()).unwrap()),
        })
        .execute(&mut connection)
        .unwrap();

    // Load the new user from the database.
    let user: User = schema::users::table.first(&mut connection).unwrap();

    // Decrypt the user's secret.
    assert_eq!(user.text.as_ref().unwrap().decrypt().unwrap(), "Very secret.");

    // The column holds the message as a JSON string.
    let raw: Option<String> = schema::users::table
        .find(user.id)
        .select(diesel::dsl::sql::<diesel::sql_types::Nullable<diesel::sql_types::Text>>("text"))
        .first(&mut connection)
        .unwrap();
    let raw: serde_json::Value = serde_json::from_str(&raw.unwrap()).unwrap();
    assert!(raw.get("p").is_some() && raw.get("h").is_some());

    // Update the user's secret.
    diesel::update(schema::users::table.find(user.id))
        .set(UserChangeset {
            text: Some(Some(
                EncryptedMessage::encrypt("Even more secret.".to_string()).unwrap(),
            )),
        })
        .execute(&mut connection)
        .unwrap();
    let user: User = schema::users::table.find(user.id).first(&mut connection).unwrap();
    assert_eq!(user.text.as_ref().unwrap().decrypt().unwrap(), "Even more secret.");

    // Clear the user's secret.
    diesel::update(schema::users::table.find(user.id))
        .set(UserChangeset { text: Some(None) })
        .execute(&mut connection)
        .unwrap();
    let user: User = schema::users::table.find(user.id).first(&mut connection).unwrap();
    assert!(user.text.is_none());
}

#[test]
fn invalid_text_fails_to_load() {
    let mut connection = establish_connection();
    connection
        .batch_execute("INSERT INTO users (text) VALUES ('not json')")
        .unwrap();

    let result: QueryResult<User> = schema::users::table.first(&mut connection);
    assert!(result.is_err());
}

#[test]
fn same_message_can_be_written_repeatedly() {
    let mut connection = establish_connection();
    let message = EncryptedMessage::<String, EncryptionConfig>::encrypt("Very secret.".to_string()).unwrap();

    // The second write reuses the JSON cached on the message by the first.
    for _ in 0..2 {
        diesel::insert_into(schema::users::table)
            .values(schema::users::text.eq(&message))
            .execute(&mut connection)
            .unwrap();
    }

    let users: Vec<User> = schema::users::table.load(&mut connection).unwrap();
    assert_eq!(users.len(), 2);
    for user in users {
        assert_eq!(user.text.unwrap().decrypt().unwrap(), "Very secret.");
    }
}
