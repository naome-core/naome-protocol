use anyhow::{Context, Result};
use ed25519_dalek::VerifyingKey;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::{fmt, str::FromStr};

/// An Ed25519 signer, identified by its 32 public key bytes.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct PublicKey([u8; 32]);

impl PublicKey {
    pub(crate) fn canonical(text: &str) -> Result<Self> {
        anyhow::ensure!(
            !text.bytes().any(|b| b.is_ascii_uppercase()),
            "expected a lowercase public key"
        );
        text.parse()
    }
}

impl From<VerifyingKey> for PublicKey {
    fn from(key: VerifyingKey) -> Self {
        Self(key.to_bytes())
    }
}

pub(super) fn verifying_key(text: &str) -> Result<VerifyingKey> {
    let mut bytes = [0; 32];
    hex::decode_to_slice(text, &mut bytes).context("expected a 32-byte hexadecimal Ed25519 key")?;
    Ok(VerifyingKey::from_bytes(&bytes)?)
}

impl FromStr for PublicKey {
    type Err = anyhow::Error;
    fn from_str(text: &str) -> Result<Self> {
        Ok(verifying_key(text)?.into())
    }
}

impl fmt::Display for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&hex::encode(self.0))
    }
}

impl Serialize for PublicKey {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for PublicKey {
    fn deserialize<D: Deserializer<'de>>(decoder: D) -> Result<Self, D::Error> {
        Self::canonical(&String::deserialize(decoder)?).map_err(serde::de::Error::custom)
    }
}
