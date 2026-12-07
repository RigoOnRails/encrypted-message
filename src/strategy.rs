//! All the encryption strategies that can be used with [`EncryptedMessage`](crate::EncryptedMessage).

use std::fmt::Debug;

use hkdf::Hkdf;
use hmac::{Hmac, KeyInit as _, Mac as _};
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::error::ConfigError;

mod private {
    pub trait Sealed {}

    impl Sealed for super::Deterministic {}
    impl Sealed for super::Randomized {}
}

pub trait Strategy: private::Sealed + Debug {
    /// Returns the key that's used with the cipher to encrypt & decrypt payloads,
    /// derived from a key provided by the [`Config`](crate::config::Config).
    fn encryption_key(key: &[u8; 32]) -> Zeroizing<[u8; 32]>;

    /// Generates a 192-bit nonce to encrypt a payload.
    fn generate_nonce(payload: &[u8], key: &[u8; 32]) -> Result<[u8; 24], ConfigError>;
}

/// This encryption strategy is guaranteed to always produce the same nonce for a payload,
/// which will generate the same encrypted message every time.
///
/// This is useful for data you'd like to be able to query, as you can simply encrypt
/// the payload you're querying for & search for the same encrypted message.
///
/// Two independent subkeys are derived from each configured key using HKDF-SHA256:
/// one is used to encrypt the payload, & the other is used to derive the nonce via HMAC-SHA256.
/// This ensures the same key material is never used for two different purposes.
#[derive(Debug, PartialEq, Eq)]
pub struct Deterministic;
impl Deterministic {
    /// HKDF `info` label for the subkey used to encrypt payloads.
    const ENCRYPTION_KEY_INFO: &[u8] = b"encrypted-message/v1/deterministic/encryption-key";

    /// HKDF `info` label for the subkey used to derive nonces.
    const NONCE_KEY_INFO: &[u8] = b"encrypted-message/v1/deterministic/nonce-key";

    /// Derives a 32-byte subkey from a configured key using HKDF-SHA256 & the provided `info` label.
    fn derive_subkey(key: &[u8; 32], info: &[u8]) -> Zeroizing<[u8; 32]> {
        let mut subkey = Zeroizing::new([0; 32]);
        Hkdf::<Sha256>::new(None, key)
            .expand(info, subkey.as_mut())
            .unwrap_or_else(|_| unreachable!("32 bytes is a valid HKDF-SHA256 output length."));

        subkey
    }
}

impl Strategy for Deterministic {
    /// Derives the encryption subkey from the configured key.
    fn encryption_key(key: &[u8; 32]) -> Zeroizing<[u8; 32]> {
        Self::derive_subkey(key, Self::ENCRYPTION_KEY_INFO)
    }

    /// Generates a deterministic 192-bit nonce for the payload, using an HMAC keyed with the nonce subkey.
    fn generate_nonce(payload: &[u8], key: &[u8; 32]) -> Result<[u8; 24], ConfigError> {
        let nonce_key = Self::derive_subkey(key, Self::NONCE_KEY_INFO);
        let mut mac = Hmac::<Sha256>::new_from_slice(nonce_key.as_ref()).map_err(|_| ConfigError::InvalidKeyLength)?;
        mac.update(payload);

        let digest = mac.finalize().into_bytes();
        let nonce = digest[0..24]
            .try_into()
            .unwrap_or_else(|_| unreachable!("HMAC-SHA256 digests are 32 bytes long."));

        Ok(nonce)
    }
}

/// This encryption strategy will produce a random nonce, regardless of the payload,
/// which will generate a different encrypted message every time.
///
/// This encryption strategy improves security by making crypto-analysis of encrypted messages harder,
/// but makes querying them without decrypting all data impossible.
#[derive(Debug, PartialEq, Eq)]
pub struct Randomized;
impl Strategy for Randomized {
    /// Uses the configured key as-is.
    fn encryption_key(key: &[u8; 32]) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(*key)
    }

    /// Generates a random 192-bit nonce for the payload.
    fn generate_nonce(_payload: &[u8], _key: &[u8; 32]) -> Result<[u8; 24], ConfigError> {
        Ok(rand::random())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use secrecy::ExposeSecret as _;

    use crate::{
        config::Config as _,
        testing::{TestConfigDeterministic, TestConfigRandomized},
        utilities::base64,
    };

    mod deterministic {
        use super::*;

        #[test]
        fn nonce_is_deterministic() {
            let key = TestConfigDeterministic.primary_key().unwrap();
            let nonce = Deterministic::generate_nonce("rigo is cool".as_bytes(), key.expose_secret()).unwrap();

            // Test that the nonce is 24 bytes long.
            assert_eq!(nonce.len(), 24);

            // Test that the nonce is deterministic.
            assert_eq!(nonce, *base64::decode("a45QUYTO6S4JLU8s9t8sIETaKDqjnVg/").unwrap());
        }

        #[test]
        fn subkeys_are_separated() {
            let key = TestConfigDeterministic.primary_key().unwrap();
            let key = key.expose_secret();

            let encryption_key = Deterministic::encryption_key(key);
            let nonce_key = Deterministic::derive_subkey(key, Deterministic::NONCE_KEY_INFO);

            // Neither subkey is the configured key, & they differ from each other.
            assert_ne!(*encryption_key, *key);
            assert_ne!(*nonce_key, *key);
            assert_ne!(*encryption_key, *nonce_key);
        }
    }

    mod randomized {
        use super::*;

        #[test]
        fn nonce_is_randomized() {
            let payload = "much secret much secure".as_bytes();
            let key = TestConfigRandomized.primary_key().unwrap();
            let first_nonce = Randomized::generate_nonce(payload, key.expose_secret()).unwrap();
            let second_nonce = Randomized::generate_nonce(payload, key.expose_secret()).unwrap();

            // Test that the nonces are 24 bytes long.
            assert_eq!(first_nonce.len(), 24);
            assert_eq!(second_nonce.len(), 24);

            // Test that the nonces never match, even when generated for the same payload.
            assert_ne!(first_nonce, second_nonce);
        }

        #[test]
        fn encryption_key_is_unchanged() {
            let key = TestConfigRandomized.primary_key().unwrap();
            assert_eq!(*Randomized::encryption_key(key.expose_secret()), *key.expose_secret());
        }
    }
}
