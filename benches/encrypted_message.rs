use std::hint::black_box;

use criterion::{Criterion, criterion_group, criterion_main};
use encrypted_message::{
    EncryptedMessage,
    config::{Config, SecretBox},
    strategy::{Deterministic, Randomized},
};
use rand::distr::{Alphanumeric, SampleString as _};

#[derive(Debug, Default)]
pub struct ConfigDeterministic;
impl Config for ConfigDeterministic {
    type Strategy = Deterministic;

    fn keys(&self) -> Vec<SecretBox<[u8; 32]>> {
        vec![Box::new(*b"uuOxfpWgRgIEo3dIrdo0hnHJHF1hntvW").into()]
    }
}

#[derive(Debug, Default)]
pub struct ConfigRandomized;
impl Config for ConfigRandomized {
    type Strategy = Randomized;

    fn keys(&self) -> Vec<SecretBox<[u8; 32]>> {
        vec![Box::new(*b"uuOxfpWgRgIEo3dIrdo0hnHJHF1hntvW").into()]
    }
}

fn encrypted_message(c: &mut Criterion) {
    // 32-byte payload.
    let payload = black_box(Alphanumeric.sample_string(&mut rand::rng(), 32));

    c.bench_function("Encrypt 32-byte payload (Deterministic)", |b| {
        b.iter(|| EncryptedMessage::<_, ConfigDeterministic>::encrypt(payload.clone()).unwrap())
    });

    c.bench_function("Encrypt 32-byte payload (Randomized)", |b| {
        b.iter(|| EncryptedMessage::<_, ConfigRandomized>::encrypt(payload.clone()).unwrap())
    });

    c.bench_function("Decrypt 32-byte payload", |b| {
        let encrypted = EncryptedMessage::<_, ConfigRandomized>::encrypt(payload.clone()).unwrap();
        b.iter(|| encrypted.decrypt().unwrap())
    });
}

criterion_group!(benches, encrypted_message);
criterion_main!(benches);
