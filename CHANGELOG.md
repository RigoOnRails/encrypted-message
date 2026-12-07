# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.4.0] - TBD

This release changes the cipher & the key derivation of the `Deterministic` strategy, so **data encrypted with 0.3.x can't be decrypted by 0.4.0**. Read the migration guide below before upgrading.

### Added
- Added `ConfigError`, with `ConfigError::InvalidKeyLength` & `ConfigError::NoKeysProvided` variants.
- Added `EncryptionError::Config`, `EncryptionError::Encryption` & `DecryptionError::Config` error variants, which are returned instead of panicking.
- Added `DecryptionError::InvalidNonceLength` & `DecryptionError::InvalidTagLength`, returned when a stored nonce or tag is valid base64 but the wrong length.
- Re-export `secrecy::SecretBox` & `secrecy::SecretString` in the `config` module.
- Declared a minimum supported Rust version of 1.88 (`rust-version` in `Cargo.toml`), driven by the updated dependencies.

### Changed
- Changed the cipher to XChaCha20Poly1305, which uses a 192-bit nonce compared to AES-GCM's 96-bit nonces. This drastically reduces the concern about using random byte sequences for nonce generation. The likelihood of a collision is considered negligible by most cryptography experts.
- The `Deterministic` strategy now derives two independent subkeys from each configured key using HKDF-SHA256: one encrypts the payload, & the other keys the HMAC-SHA256 that derives the nonce. Previously, the same key was used for both purposes. The `Randomized` strategy still uses the configured key as-is.
- `Config::primary_key` now returns `Result<SecretBox<[u8; 32]>, ConfigError>`, & returns `ConfigError::NoKeysProvided` instead of panicking when `Config::keys` is empty.
- `Strategy::generate_nonce_for` has been renamed to `Strategy::generate_nonce` & now returns a `Result`. `Strategy` also gained an `encryption_key` method. The trait is sealed, so this only matters if you called these methods directly.
- `Config::keys` now returns `Vec<SecretBox<[u8; 32]>>` instead of `Vec<Secret<[u8; 32]>>`, following the upgrade to `secrecy` 0.10.
- The crate now uses the Rust 2024 edition.
- `ConfigError`, `EncryptionError` & `DecryptionError` are now `#[non_exhaustive]`, so future variants won't be breaking changes. Exhaustive `match`es on them need a wildcard arm.
- Updated dependencies: `chacha20poly1305` 0.11, `hmac` 0.13, `sha2` 0.11, `rand` 0.10, `secrecy` 0.10, `thiserror` 2, `base64` 0.23, `diesel` 2.4, `zeroize` 1.9, `serde` & `serde_json`. Added `hkdf` 0.13.

### Fixed
- The decryption buffer is now zeroized on drop.
- Decrypting a message whose nonce or tag had the wrong length panicked instead of returning an error.
- Decrypting with a configuration that provides no keys now returns `ConfigError::NoKeysProvided` instead of `DecryptionError::Decryption`.

### Migration from 0.3.x

**Encrypted data.** 0.3.x encrypted with AES-256-GCM, 0.4.0 encrypts with XChaCha20Poly1305, & the `Deterministic` strategy now derives its keys differently. 0.4.0 can't decrypt anything written by 0.3.x, & there's no built-in fallback. To keep existing data:

1. While still on 0.3.x, read & decrypt every stored `EncryptedMessage` into its plaintext payload (for example, in a one-off migration job or by exporting to a secure location).
2. Upgrade to 0.4.0.
3. Re-encrypt each payload with `EncryptedMessage::encrypt` (or `encrypt_with_config`) & write it back.

To do it in a single program, Cargo lets you depend on both versions at once by renaming the old one, e.g. `encrypted_message_legacy = { package = "encrypted-message", version = "0.3" }`, then decrypting with `encrypted_message_legacy` & re-encrypting with `encrypted_message`. Each version needs its own `Config` implementation.

Deterministic ciphertexts change too, so any lookup values you've precomputed (e.g. encrypted emails used in `WHERE` clauses) must be regenerated after re-encrypting.

**Configuration.** Replace `Secret` with `SecretBox` in your `Config` implementation & box the keys:

```rust
// 0.3.x
fn keys(&self) -> Vec<Secret<[u8; 32]>> {
    vec![(*b"uuOxfpWgRgIEo3dIrdo0hnHJHF1hntvW").into()]
}

// 0.4.0
fn keys(&self) -> Vec<SecretBox<[u8; 32]>> {
    vec![Box::new(*b"uuOxfpWgRgIEo3dIrdo0hnHJHF1hntvW").into()]
}
```

To avoid leaving copies of a key on the stack, build it in place with `SecretBox::init_with_mut(|key: &mut [u8; 32]| { /* fill key */ })`. Use `SecretString` where you previously used `Secret<String>`.

## [0.3.0] - 2024-04-28

### Added
- Re-export `secrecy::ExposeSecret` in the `config` module.

### Changed
- `key_config::KeyConfig` has been moved to `config::Config` & is no longer exposed through `lib.rs`. You'll have to use the full path to reach it.
- The encryption strategy is no longer configured on the `EncryptedMessage` itself, but rather inside its `Config` type.

### Removed
- Removed the `utilities::key_decoder` module, as it's out of scope for this library.
- Removed the `utilities::key_generation` module, as it's out of scope for this library.
- Removed the `with_new_payload` & `with_new_payload_and_key_config` methods, as they add no value.

## [0.2.0] - 2024-04-23

First official release.

[Unreleased]: https://github.com/RigoOnRails/encrypted-message/compare/v0.4.0...HEAD
[0.4.0]: https://github.com/RigoOnRails/encrypted-message/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/RigoOnRails/encrypted-message/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/RigoOnRails/encrypted-message/releases/tag/v0.2.0
