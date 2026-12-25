//! Post-quantum cryptography primitives for QuantaCore (`QCR`).
//!
//! - **Signatures:** NIST FIPS 204 `ML-DSA-65` (Dilithium3, Security Category 3)
//! - **Hashing:** `BLAKE3` (256-bit, domain-separated)
//! - **Addresses:** Versioned crypto-agile Bech32m (`qcr1...`)

use bech32::{Bech32m, Hrp};
use fips204::ml_dsa_65;
use fips204::traits::{KeyGen, SerDes, Signer, Verifier};
use rand_core::OsRng;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use zeroize::Zeroize;

use crate::params::ADDRESS_HRP;

/// Algorithm identifier for `ML-DSA-65` (FIPS 204).
pub const ALGO_ML_DSA_65: u8 = 0x01;

/// Byte lengths for FIPS 204 ML-DSA-65 artifacts.
pub const ML_DSA_65_PK_LEN: usize = ml_dsa_65::PK_LEN; // 1,952 bytes
pub const ML_DSA_65_SK_LEN: usize = ml_dsa_65::SK_LEN; // 4,032 bytes
pub const ML_DSA_65_SIG_LEN: usize = ml_dsa_65::SIG_LEN; // 3,309 bytes

/// Domain-separation context passed to ML-DSA-65 sign/verify.
const SIG_CONTEXT: &[u8] = b"QuantaCore-QCR-v1";

pub type Hash32 = [u8; 32];
pub type PubKeyHash = [u8; 20];

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("key generation failed")]
    KeyGenFailed,
    #[error("invalid public key length or encoding")]
    InvalidPublicKey,
    #[error("invalid secret key length or encoding")]
    InvalidSecretKey,
    #[error("invalid signature length or encoding")]
    InvalidSignature,
    #[error("signing failed")]
    SignFailed,
    #[error("unsupported signature algorithm id: 0x{0:02x}")]
    UnsupportedAlgo(u8),
    #[error("invalid address encoding: {0}")]
    InvalidAddress(String),
}

/// Decoded versioned QuantaCore address payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Address {
    /// Crypto-agile algorithm identifier (e.g. `0x01` = ML-DSA-65).
    pub algo_id: u8,
    /// First 20 bytes of `BLAKE3(domain || pubkey)`.
    pub pubkey_hash: PubKeyHash,
}

impl Address {
    /// Derives a crypto-agile address from an algorithm ID and public key bytes.
    pub fn from_pubkey(algo_id: u8, pubkey: &[u8]) -> Result<Self, CryptoError> {
        if algo_id != ALGO_ML_DSA_65 {
            return Err(CryptoError::UnsupportedAlgo(algo_id));
        }
        if pubkey.len() != ML_DSA_65_PK_LEN {
            return Err(CryptoError::InvalidPublicKey);
        }
        let digest = domain_hash("QCR-ADDR-v1", &[&[algo_id], pubkey]);
        let mut pubkey_hash = [0u8; 20];
        pubkey_hash.copy_from_slice(&digest[..20]);
        Ok(Self {
            algo_id,
            pubkey_hash,
        })
    }

    /// Encodes the address as a Bech32m string starting with `qcr1`.
    pub fn encode(&self) -> String {
        let mut payload = [0u8; 21];
        payload[0] = self.algo_id;
        payload[1..21].copy_from_slice(&self.pubkey_hash);
        let hrp = Hrp::parse(ADDRESS_HRP).expect("valid static HRP");
        bech32::encode::<Bech32m>(hrp, &payload).expect("valid bech32m encoding")
    }

    /// Decodes a `qcr1...` Bech32m address string.
    pub fn decode(s: &str) -> Result<Self, CryptoError> {
        let (hrp, data) = bech32::decode(s).map_err(|e| CryptoError::InvalidAddress(e.to_string()))?;
        if hrp.as_str() != ADDRESS_HRP {
            return Err(CryptoError::InvalidAddress(format!(
                "expected prefix '{ADDRESS_HRP}', got '{}'",
                hrp.as_str()
            )));
        }
        if data.len() != 21 {
            return Err(CryptoError::InvalidAddress(format!(
                "expected 21-byte payload, got {}",
                data.len()
            )));
        }
        let algo_id = data[0];
        if algo_id != ALGO_ML_DSA_65 {
            return Err(CryptoError::UnsupportedAlgo(algo_id));
        }
        let mut pubkey_hash = [0u8; 20];
        pubkey_hash.copy_from_slice(&data[1..21]);
        Ok(Self {
            algo_id,
            pubkey_hash,
        })
    }
}

impl std::fmt::Display for Address {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.encode())
    }
}

/// An ML-DSA-65 post-quantum keypair with secret key zeroization on drop.
pub struct PqcKeypair {
    pub algo_id: u8,
    pub public_key: Vec<u8>,
    secret_key: Vec<u8>,
}

impl Drop for PqcKeypair {
    fn drop(&mut self) {
        self.secret_key.zeroize();
    }
}

impl PqcKeypair {
    /// Generates a fresh ML-DSA-65 keypair using the OS CSPRNG.
    pub fn generate() -> Result<Self, CryptoError> {
        let (pk, sk) =
            ml_dsa_65::KG::try_keygen_with_rng(&mut OsRng).map_err(|_| CryptoError::KeyGenFailed)?;
        Ok(Self {
            algo_id: ALGO_ML_DSA_65,
            public_key: pk.into_bytes().to_vec(),
            secret_key: sk.into_bytes().to_vec(),
        })
    }

    /// Reconstructs a keypair from raw serialized bytes.
    pub fn from_bytes(algo_id: u8, public_key: Vec<u8>, secret_key: Vec<u8>) -> Result<Self, CryptoError> {
        if algo_id != ALGO_ML_DSA_65 {
            return Err(CryptoError::UnsupportedAlgo(algo_id));
        }
        if public_key.len() != ML_DSA_65_PK_LEN {
            return Err(CryptoError::InvalidPublicKey);
        }
        if secret_key.len() != ML_DSA_65_SK_LEN {
            return Err(CryptoError::InvalidSecretKey);
        }
        Ok(Self {
            algo_id,
            public_key,
            secret_key,
        })
    }

    /// Returns a read-only view of the raw secret key bytes (for encrypted wallet serialization).
    pub fn secret_key_bytes(&self) -> &[u8] {
        &self.secret_key
    }

    /// Returns the `qcr1...` address for this keypair.
    pub fn address(&self) -> Address {
        Address::from_pubkey(self.algo_id, &self.public_key).expect("valid keypair public key")
    }

    /// Signs a message digest with ML-DSA-65 (FIPS 204).
    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let sk_arr: [u8; ML_DSA_65_SK_LEN] = self
            .secret_key
            .as_slice()
            .try_into()
            .map_err(|_| CryptoError::InvalidSecretKey)?;
        let sk = ml_dsa_65::PrivateKey::try_from_bytes(sk_arr)
            .map_err(|_| CryptoError::InvalidSecretKey)?;
        let sig = sk
            .try_sign_with_rng(&mut OsRng, message, SIG_CONTEXT)
            .map_err(|_| CryptoError::SignFailed)?;
        Ok(sig.to_vec())
    }
}

/// Verifies a post-quantum signature against `message` and `public_key`.
pub fn verify_signature(algo_id: u8, public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    if algo_id != ALGO_ML_DSA_65 {
        return false;
    }
    let pk_arr: [u8; ML_DSA_65_PK_LEN] = match public_key.try_into() {
        Ok(a) => a,
        Err(_) => return false,
    };
    let sig_arr: [u8; ML_DSA_65_SIG_LEN] = match signature.try_into() {
        Ok(a) => a,
        Err(_) => return false,
    };
    let pk = match ml_dsa_65::PublicKey::try_from_bytes(pk_arr) {
        Ok(k) => k,
        Err(_) => return false,
    };
    pk.verify(message, &sig_arr, SIG_CONTEXT)
}

/// Computes a domain-separated BLAKE3 256-bit hash.
pub fn domain_hash(domain: &str, parts: &[&[u8]]) -> Hash32 {
    let mut hasher = blake3::Hasher::new();
    hasher.update(&(domain.len() as u32).to_le_bytes());
    hasher.update(domain.as_bytes());
    for part in parts {
        hasher.update(&(part.len() as u64).to_le_bytes());
        hasher.update(part);
    }
    *hasher.finalize().as_bytes()
}

/// Computes a domain-separated Merkle root over a list of 32-byte hashes.
pub fn merkle_root(leaves: &[Hash32]) -> Hash32 {
    if leaves.is_empty() {
        return domain_hash("QCR-MERKLE-EMPTY-v1", &[]);
    }
    let mut level: Vec<Hash32> = leaves
        .iter()
        .map(|leaf| domain_hash("QCR-MERKLE-LEAF-v1", &[leaf]))
        .collect();

    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        for chunk in level.chunks(2) {
            let left = &chunk[0];
            let right = chunk.get(1).unwrap_or(left);
            next.push(domain_hash("QCR-MERKLE-NODE-v1", &[left, right]));
        }
        level = next;
    }
    level[0]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ml_dsa_65_sign_verify_and_address_roundtrip() {
        let kp = PqcKeypair::generate().expect("keygen");
        assert_eq!(kp.public_key.len(), ML_DSA_65_PK_LEN);
        assert_eq!(kp.secret_key_bytes().len(), ML_DSA_65_SK_LEN);

        let addr = kp.address();
        let encoded = addr.encode();
        assert!(encoded.starts_with("qcr1"));
        let decoded = Address::decode(&encoded).expect("decode");
        assert_eq!(addr, decoded);

        let msg = b"hello quantum world";
        let sig = kp.sign(msg).expect("sign");
        assert_eq!(sig.len(), ML_DSA_65_SIG_LEN);
        assert!(verify_signature(ALGO_ML_DSA_65, &kp.public_key, msg, &sig));
        assert!(!verify_signature(ALGO_ML_DSA_65, &kp.public_key, b"tampered", &sig));
    }

    #[test]
    fn merkle_root_is_deterministic_and_sensitive() {
        let a = domain_hash("T", &[b"tx1"]);
        let b = domain_hash("T", &[b"tx2"]);
        assert_eq!(merkle_root(&[a, b]), merkle_root(&[a, b]));
        assert_ne!(merkle_root(&[a, b]), merkle_root(&[b, a]));
    }
}
