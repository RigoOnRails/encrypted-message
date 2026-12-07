use crate::{
    config::{Config, SecretBox},
    strategy::{Deterministic, Randomized},
};

#[derive(Debug, Default, PartialEq, Eq)]
pub struct TestConfigDeterministic;
impl Config for TestConfigDeterministic {
    type Strategy = Deterministic;

    fn keys(&self) -> Vec<SecretBox<[u8; 32]>> {
        vec![
            Box::new(*b"uuOxfpWgRgIEo3dIrdo0hnHJHF1hntvW").into(),
            Box::new(*b"tiwQCWKCsW1d6qzZfp7HYvnRqZPYYhMt").into(),
        ]
    }
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct TestConfigRandomized;
impl Config for TestConfigRandomized {
    type Strategy = Randomized;

    fn keys(&self) -> Vec<SecretBox<[u8; 32]>> {
        vec![
            Box::new(*b"uuOxfpWgRgIEo3dIrdo0hnHJHF1hntvW").into(),
            Box::new(*b"tiwQCWKCsW1d6qzZfp7HYvnRqZPYYhMt").into(),
        ]
    }
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct TestConfigEmpty;
impl Config for TestConfigEmpty {
    type Strategy = Randomized;

    fn keys(&self) -> Vec<SecretBox<[u8; 32]>> {
        vec![]
    }
}
