use anyhow::{Context, Result, ensure};
use libcrux_ml_dsa::ml_dsa_44::{self as dsa, MLDSA44Signature, MLDSA44VerificationKey};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::{fmt, str::FromStr, sync::Arc};

pub const SIGNATURE_SCHEME: &str = "ML-DSA-44-v1";

/// A fresh ML-DSA-44 key. Never reuse seeds from other algorithms.
pub struct SigningKey(dsa::MLDSA44KeyPair);

impl SigningKey {
    pub fn from_seed(seed: [u8; 32]) -> Self {
        Self(dsa::generate_key_pair(seed))
    }

    pub fn verifying_key(&self) -> PublicKey {
        PublicKey(Arc::new(*self.0.verification_key.as_ref()))
    }

    pub(super) fn sign(&self, message: &[u8]) -> Result<String> {
        // FIPS 204 pure deterministic variant. REP context is in the message.
        let signature = dsa::sign(&self.0.signing_key, message, &[], [0; 32])
            .map_err(|_| anyhow::anyhow!("ML-DSA signing failed"))?;
        Ok(hex::encode(signature.as_slice()))
    }
}

/// A current policy signer, identified by its complete ML-DSA-44 public key.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct PublicKey(Arc<[u8; MLDSA44VerificationKey::len()]>);

impl PublicKey {
    pub const BYTE_LEN: usize = MLDSA44VerificationKey::len();
    pub(crate) fn canonical(text: &str) -> Result<Self> {
        ensure!(
            !text.bytes().any(|b| b.is_ascii_uppercase()),
            "expected a lowercase public key"
        );
        text.parse()
    }

    pub(super) fn verify(&self, message: &[u8], signature: &str) -> Result<()> {
        let mut sig = MLDSA44Signature::zero();
        ensure!(
            !signature.bytes().any(|b| b.is_ascii_uppercase()),
            "expected a lowercase signature"
        );
        hex::decode_to_slice(signature, sig.as_mut_slice())?;
        dsa::verify(&MLDSA44VerificationKey::new(*self.0), message, &[], &sig)
            .map_err(|_| anyhow::anyhow!("invalid ML-DSA signature"))
    }
}

impl FromStr for PublicKey {
    type Err = anyhow::Error;
    fn from_str(text: &str) -> Result<Self> {
        let mut bytes = [0; MLDSA44VerificationKey::len()];
        hex::decode_to_slice(text, &mut bytes)
            .context("expected a hexadecimal ML-DSA-44 public key")?;
        Ok(Self(Arc::new(bytes)))
    }
}

impl fmt::Display for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&hex::encode(self.0.as_slice()))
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
