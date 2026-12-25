//! Post-quantum cryptography primitives for QuantaCore (`QCR`).
//!
//! Supports **crypto-agile** dual post-quantum signature algorithms:
//! - `0x01`: NIST FIPS 204 `ML-DSA-65` (lattice-based Dilithium3, default)
//! - `0x02`: NIST FIPS 205 `SLH-DSA-SHAKE-128f` (pure hash-based backup)
//!
//! Plus:
//! - **Hashing:** `BLAKE3` (256-bit, domain-separated)
//! - **Addresses:** Versioned crypto-agile Bech32m (`qcr1...`)
//! - **Deterministic Recovery:** Seed-derived keygen compatible with 24-word BIP-39 mnemonics

use bech32::{Bech32m, Hrp};
use fips204::ml_dsa_65;
use fips204::traits::{KeyGen as Fips204KeyGen, SerDes as Fips204SerDes, Signer as Fips204Signer, Verifier as Fips204Verifier};
use fips205::slh_dsa_shake_128f;
use fips205::traits::{KeyGen as Fips205KeyGen, SerDes as Fips205SerDes, Signer as Fips205Signer, Verifier as Fips205Verifier};
use rand_core::OsRng;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use zeroize::Zeroize;

use crate::params::ADDRESS_HRP;

/// Algorithm identifier for `ML-DSA-65` (FIPS 204, lattice-based).
pub const ALGO_ML_DSA_65: u8 = 0x01;
/// Algorithm identifier for `SLH-DSA-SHAKE-128f` (FIPS 205, hash-based backup).
pub const ALGO_SLH_DSA_SHAKE_128F: u8 = 0x02;

/// Byte lengths for FIPS 204 ML-DSA-65 artifacts.
pub const ML_DSA_65_PK_LEN: usize = ml_dsa_65::PK_LEN; // 1,952 bytes
pub const ML_DSA_65_SK_LEN: usize = ml_dsa_65::SK_LEN; // 4,032 bytes
pub const ML_DSA_65_SIG_LEN: usize = ml_dsa_65::SIG_LEN; // 3,309 bytes

/// Byte lengths for FIPS 205 SLH-DSA-SHAKE-128f artifacts.
pub const SLH_DSA_PK_LEN: usize = slh_dsa_shake_128f::PK_LEN; // 32 bytes
pub const SLH_DSA_SK_LEN: usize = slh_dsa_shake_128f::SK_LEN; // 64 bytes
pub const SLH_DSA_SIG_LEN: usize = slh_dsa_shake_128f::SIG_LEN; // 17,088 bytes

/// Domain-separation context passed to post-quantum sign/verify.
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

/// Returns a human-readable name for a supported signature algorithm ID.
pub fn algo_name(algo_id: u8) -> &'static str {
    match algo_id {
        ALGO_ML_DSA_65 => "ML-DSA-65 (FIPS 204)",
        ALGO_SLH_DSA_SHAKE_128F => "SLH-DSA-SHAKE-128f (FIPS 205)",
        _ => "unknown",
    }
}

/// Decoded versioned QuantaCore address payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Address {
    /// Crypto-agile algorithm identifier (`0x01` = ML-DSA-65, `0x02` = SLH-DSA-SHAKE-128f).
    pub algo_id: u8,
    /// First 20 bytes of `BLAKE3(domain || algo_id || pubkey)`.
    pub pubkey_hash: PubKeyHash,
}

impl Address {
    /// Derives a crypto-agile address from an algorithm ID and public key bytes.
    pub fn from_pubkey(algo_id: u8, pubkey: &[u8]) -> Result<Self, CryptoError> {
        let expected_len = match algo_id {
            ALGO_ML_DSA_65 => ML_DSA_65_PK_LEN,
            ALGO_SLH_DSA_SHAKE_128F => SLH_DSA_PK_LEN,
            _ => return Err(CryptoError::UnsupportedAlgo(algo_id)),
        };
        if pubkey.len() != expected_len {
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
        let (hrp, data) =
            bech32::decode(s).map_err(|e| CryptoError::InvalidAddress(e.to_string()))?;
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
        if algo_id != ALGO_ML_DSA_65 && algo_id != ALGO_SLH_DSA_SHAKE_128F {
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

/// A post-quantum keypair (`ML-DSA-65` or `SLH-DSA-SHAKE-128f`) with secret key zeroization.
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
    /// Generates a fresh default `ML-DSA-65` keypair using the OS CSPRNG.
    pub fn generate() -> Result<Self, CryptoError> {
        Self::generate_with_algo(ALGO_ML_DSA_65)
    }

    /// Generates a fresh post-quantum keypair for the specified `algo_id`.
    pub fn generate_with_algo(algo_id: u8) -> Result<Self, CryptoError> {
        match algo_id {
            ALGO_ML_DSA_65 => {
                let (pk, sk) = ml_dsa_65::KG::try_keygen_with_rng(&mut OsRng)
                    .map_err(|_| CryptoError::KeyGenFailed)?;
                Ok(Self {
                    algo_id,
                    public_key: pk.into_bytes().to_vec(),
                    secret_key: sk.into_bytes().to_vec(),
                })
            }
            ALGO_SLH_DSA_SHAKE_128F => {
                let (pk, sk) = slh_dsa_shake_128f::KG::try_keygen_with_rng(&mut OsRng)
                    .map_err(|_| CryptoError::KeyGenFailed)?;
                Ok(Self {
                    algo_id,
                    public_key: pk.into_bytes().to_vec(),
                    secret_key: sk.into_bytes().to_vec(),
                })
            }
            _ => Err(CryptoError::UnsupportedAlgo(algo_id)),
        }
    }

    /// Deterministically derives a post-quantum keypair from a 64-byte BIP-39 seed.
    pub fn from_seed(algo_id: u8, seed: &[u8; 64]) -> Result<Self, CryptoError> {
        match algo_id {
            ALGO_ML_DSA_65 => {
                let mut xi = domain_hash("QCR-MLDSA65-SEED-v1", &[seed]);
                let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(&xi);
                xi.zeroize();
                Ok(Self {
                    algo_id,
                    public_key: pk.into_bytes().to_vec(),
                    secret_key: sk.into_bytes().to_vec(),
                })
            }
            ALGO_SLH_DSA_SHAKE_128F => {
                let mut s1 = domain_hash("QCR-SLHDSA-SEED1-v1", &[seed]);
                let mut s2 = domain_hash("QCR-SLHDSA-SEED2-v1", &[seed]);
                let mut sk_seed = [0u8; 16];
                let mut sk_prf = [0u8; 16];
                let mut pk_seed = [0u8; 16];
                sk_seed.copy_from_slice(&s1[0..16]);
                sk_prf.copy_from_slice(&s1[16..32]);
                pk_seed.copy_from_slice(&s2[0..16]);
                s1.zeroize();
                s2.zeroize();

                let (pk, sk) = slh_dsa_shake_128f::KG::keygen_with_seeds(&sk_seed, &sk_prf, &pk_seed);
                sk_seed.zeroize();
                sk_prf.zeroize();
                pk_seed.zeroize();
                Ok(Self {
                    algo_id,
                    public_key: pk.into_bytes().to_vec(),
                    secret_key: sk.into_bytes().to_vec(),
                })
            }
            _ => Err(CryptoError::UnsupportedAlgo(algo_id)),
        }
    }

    /// Reconstructs a keypair from raw serialized bytes.
    pub fn from_bytes(
        algo_id: u8,
        public_key: Vec<u8>,
        secret_key: Vec<u8>,
    ) -> Result<Self, CryptoError> {
        let (exp_pk, exp_sk) = match algo_id {
            ALGO_ML_DSA_65 => (ML_DSA_65_PK_LEN, ML_DSA_65_SK_LEN),
            ALGO_SLH_DSA_SHAKE_128F => (SLH_DSA_PK_LEN, SLH_DSA_SK_LEN),
            _ => return Err(CryptoError::UnsupportedAlgo(algo_id)),
        };
        if public_key.len() != exp_pk {
            return Err(CryptoError::InvalidPublicKey);
        }
        if secret_key.len() != exp_sk {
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

    /// Signs a message digest using this keypair's post-quantum algorithm.
    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>, CryptoError> {
        match self.algo_id {
            ALGO_ML_DSA_65 => {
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
            ALGO_SLH_DSA_SHAKE_128F => {
                let sk_arr: [u8; SLH_DSA_SK_LEN] = self
                    .secret_key
                    .as_slice()
                    .try_into()
                    .map_err(|_| CryptoError::InvalidSecretKey)?;
                let sk = slh_dsa_shake_128f::PrivateKey::try_from_bytes(&sk_arr)
                    .map_err(|_| CryptoError::InvalidSecretKey)?;
                let sig = sk
                    .try_sign_with_rng(&mut OsRng, message, SIG_CONTEXT, true)
                    .map_err(|_| CryptoError::SignFailed)?;
                Ok(sig.to_vec())
            }
            _ => Err(CryptoError::UnsupportedAlgo(self.algo_id)),
        }
    }
}

/// Verifies a post-quantum signature (`ML-DSA-65` or `SLH-DSA-SHAKE-128f`).
pub fn verify_signature(algo_id: u8, public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    match algo_id {
        ALGO_ML_DSA_65 => {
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
        ALGO_SLH_DSA_SHAKE_128F => {
            let pk_arr: [u8; SLH_DSA_PK_LEN] = match public_key.try_into() {
                Ok(a) => a,
                Err(_) => return false,
            };
            let sig_arr: [u8; SLH_DSA_SIG_LEN] = match signature.try_into() {
                Ok(a) => a,
                Err(_) => return false,
            };
            let pk = match slh_dsa_shake_128f::PublicKey::try_from_bytes(&pk_arr) {
                Ok(k) => k,
                Err(_) => return false,
            };
            pk.verify(message, &sig_arr, SIG_CONTEXT)
        }
        _ => false,
    }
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
    fn slh_dsa_backup_sign_verify_and_address_roundtrip() {
        let kp = PqcKeypair::generate_with_algo(ALGO_SLH_DSA_SHAKE_128F).expect("slh keygen");
        assert_eq!(kp.public_key.len(), SLH_DSA_PK_LEN);
        assert_eq!(kp.secret_key_bytes().len(), SLH_DSA_SK_LEN);

        let addr = kp.address();
        assert_eq!(addr.algo_id, ALGO_SLH_DSA_SHAKE_128F);
        let decoded = Address::decode(&addr.encode()).expect("decode");
        assert_eq!(addr, decoded);

        let msg = b"hash-based backup";
        let sig = kp.sign(msg).expect("slh sign");
        assert_eq!(sig.len(), SLH_DSA_SIG_LEN);
        assert!(verify_signature(ALGO_SLH_DSA_SHAKE_128F, &kp.public_key, msg, &sig));
        assert!(!verify_signature(ALGO_SLH_DSA_SHAKE_128F, &kp.public_key, b"tampered", &sig));
    }

    #[test]
    fn merkle_root_is_deterministic_and_sensitive() {
        let a = domain_hash("T", &[b"tx1"]);
        let b = domain_hash("T", &[b"tx2"]);
        assert_eq!(merkle_root(&[a, b]), merkle_root(&[a, b]));
        assert_ne!(merkle_root(&[a, b]), merkle_root(&[b, a]));
    }
}
