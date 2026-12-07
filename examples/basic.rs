//! This example demonstrates how to use `encrypted-message` to encrypt & decrypt a payload.

use encrypted_message::{
    EncryptedMessage,
    config::{Config, ExposeSecret as _, SecretBox, SecretString},
    strategy::Randomized,
};

/// NOTE: Never hardcode your keys like this, obviously.
#[derive(Debug, Default)]
struct EncryptionConfig;
impl Config for EncryptionConfig {
    type Strategy = Randomized;

    fn keys(&self) -> Vec<SecretBox<[u8; 32]>> {
        let encoded_keys = [SecretString::from(
            "75754f7866705767526749456f33644972646f30686e484a484631686e747657",
        )];

        encoded_keys
            .iter()
            .map(|hex_key| {
                SecretBox::init_with_mut(|key: &mut [u8; 32]| {
                    hex::decode_to_slice(hex_key.expose_secret(), key).unwrap();
                })
            })
            .collect()
    }
}

fn main() {
    // Encrypt a user's diary.
    let diary = EncryptedMessage::<_, EncryptionConfig>::encrypt("Very personal stuff".to_string()).unwrap();
    println!("Encrypted diary: {diary:#?}");

    // Decrypt the user's diary.
    let decrypted = diary.decrypt().unwrap();
    println!("Decrypted diary: {decrypted}");
}
