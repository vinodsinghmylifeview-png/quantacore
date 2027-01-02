//! Encrypted post-quantum wallet keystore for QuantaCore (`QCR`).
//!
//! Secret keys are encrypted on disk using:
//! - Key derivation: `Argon2id` (64 MiB, t=3, p=1) with a random 16-byte salt
//! - Authenticated encryption: `ChaCha20-Poly1305` with a random 12-byte nonce
//! - In-memory cleanup: `zeroize` wipes derived keys and secret bytes on drop

use argon2::{Algorithm, Argon2, Params, Version};
use bip39::{Language, Mnemonic};
use chacha20poly1305::{
    aead::{Aead, KeyInit},
    ChaCha20Poly1305, Nonce,
};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;
use thiserror::Error;
use zeroize::Zeroize;

use crate::crypto::{Address, CryptoError, PqcKeypair};

const WALLET_FORMAT_VERSION: u16 = 1;
const KDF_MEM_KIB: u32 = 65_536; // 64 MiB
const KDF_TIME_COST: u32 = 3;
const KDF_LANES: u32 = 1;

#[derive(Debug, Error)]
pub enum WalletError {
    #[error("crypto error: {0}")]
    Crypto(#[from] CryptoError),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("serialization error: {0}")]
    Serde(#[from] serde_json::Error),
    #[error("key derivation failed")]
    KdfFailed,
    #[error("decryption failed (wrong password or corrupted wallet file)")]
    DecryptFailed,
    #[error("wallet file version {0} is not supported")]
    UnsupportedVersion(u16),
    #[error("wallet public key does not match stored address")]
    AddressMismatch,
    #[error("invalid BIP-39 mnemonic phrase: {0}")]
    InvalidMnemonic(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct EncryptedKeystore {
    version: u16,
    algo_id: u8,
    address: String,
    kdf: String,
    kdf_mem_kib: u32,
    kdf_time_cost: u32,
    kdf_lanes: u32,
    salt_hex: String,
    nonce_hex: String,
    public_key_hex: String,
    ciphertext_hex: String,
}

/// An unlocked QuantaCore wallet held in memory.
pub struct Wallet {
    pub keypair: PqcKeypair,
}

impl Wallet {
    /// Generates a new default `ML-DSA-65` wallet.
    pub fn generate() -> Result<Self, WalletError> {
        Ok(Self {
            keypair: PqcKeypair::generate()?,
        })
    }

    /// Generates a new wallet for the specified post-quantum algorithm (`0x01` or `0x02`).
    pub fn generate_with_algo(algo_id: u8) -> Result<Self, WalletError> {
        Ok(Self {
            keypair: PqcKeypair::generate_with_algo(algo_id)?,
        })
    }

    /// Generates a new wallet deterministically backed by a **24-word BIP-39 mnemonic**.
    pub fn generate_with_mnemonic(algo_id: u8) -> Result<(Self, String), WalletError> {
        let mnemonic = Mnemonic::generate_in(Language::English, 24)
            .map_err(|e| WalletError::InvalidMnemonic(e.to_string()))?;
        let phrase = mnemonic.to_string();
        let wallet = Self::restore_from_mnemonic(algo_id, &phrase)?;
        Ok((wallet, phrase))
    }

    /// Restores a deterministic post-quantum wallet from a BIP-39 mnemonic phrase.
    pub fn restore_from_mnemonic(algo_id: u8, phrase: &str) -> Result<Self, WalletError> {
        let mnemonic = Mnemonic::parse_in_normalized(Language::English, phrase.trim())
            .map_err(|e| WalletError::InvalidMnemonic(e.to_string()))?;
        let mut seed = mnemonic.to_seed("");
        let keypair = PqcKeypair::from_seed(algo_id, &seed)?;
        seed.zeroize();
        Ok(Self { keypair })
    }

    /// Returns the `qcr1...` address.
    pub fn address(&self) -> Address {
        self.keypair.address()
    }

    /// Encrypts and writes the wallet keystore atomically to `path`.
    pub fn save_encrypted(&self, path: &Path, password: &str) -> Result<(), WalletError> {
        let mut salt = [0u8; 16];
        let mut nonce_bytes = [0u8; 12];
        OsRng.fill_bytes(&mut salt);
        OsRng.fill_bytes(&mut nonce_bytes);

        let mut key = derive_key(password, &salt, KDF_MEM_KIB, KDF_TIME_COST, KDF_LANES)?;
        let cipher = ChaCha20Poly1305::new_from_slice(&key).map_err(|_| WalletError::KdfFailed)?;
        key.zeroize();

        let nonce = Nonce::from_slice(&nonce_bytes);
        let ciphertext = cipher
            .encrypt(nonce, self.keypair.secret_key_bytes())
            .map_err(|_| WalletError::KdfFailed)?;

        let keystore = EncryptedKeystore {
            version: WALLET_FORMAT_VERSION,
            algo_id: self.keypair.algo_id,
            address: self.address().encode(),
            kdf: "argon2id".to_string(),
            kdf_mem_kib: KDF_MEM_KIB,
            kdf_time_cost: KDF_TIME_COST,
            kdf_lanes: KDF_LANES,
            salt_hex: hex::encode(salt),
            nonce_hex: hex::encode(nonce_bytes),
            public_key_hex: hex::encode(&self.keypair.public_key),
            ciphertext_hex: hex::encode(ciphertext),
        };

        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let json = serde_json::to_string_pretty(&keystore)?;
        let tmp_path = path.with_extension("tmp");
        fs::write(&tmp_path, json)?;
        fs::rename(&tmp_path, path)?;
        Ok(())
    }

    /// Loads and decrypts an encrypted wallet keystore from `path`.
    pub fn load_encrypted(path: &Path, password: &str) -> Result<Self, WalletError> {
        let json = fs::read_to_string(path)?;
        let ks: EncryptedKeystore = serde_json::from_str(&json)?;
        if ks.version != WALLET_FORMAT_VERSION {
            return Err(WalletError::UnsupportedVersion(ks.version));
        }
        let salt = hex::decode(&ks.salt_hex).map_err(|_| WalletError::DecryptFailed)?;
        let nonce_bytes = hex::decode(&ks.nonce_hex).map_err(|_| WalletError::DecryptFailed)?;
        let pubkey = hex::decode(&ks.public_key_hex).map_err(|_| WalletError::DecryptFailed)?;
        let ciphertext = hex::decode(&ks.ciphertext_hex).map_err(|_| WalletError::DecryptFailed)?;
        if nonce_bytes.len() != 12 {
            return Err(WalletError::DecryptFailed);
        }

        if !(16..=524_288).contains(&ks.kdf_mem_kib)
            || !(1..=32).contains(&ks.kdf_time_cost)
            || !(1..=16).contains(&ks.kdf_lanes)
        {
            return Err(WalletError::KdfFailed);
        }
        let mut key = derive_key(password, &salt, ks.kdf_mem_kib, ks.kdf_time_cost, ks.kdf_lanes)?;
        let cipher = ChaCha20Poly1305::new_from_slice(&key).map_err(|_| WalletError::KdfFailed)?;
        key.zeroize();

        let nonce = Nonce::from_slice(&nonce_bytes);
        let mut sk_bytes = cipher
            .decrypt(nonce, ciphertext.as_slice())
            .map_err(|_| WalletError::DecryptFailed)?;

        let keypair = PqcKeypair::from_bytes(ks.algo_id, pubkey, sk_bytes.clone());
        sk_bytes.zeroize();
        let keypair = keypair?;

        if keypair.address().encode() != ks.address {
            return Err(WalletError::AddressMismatch);
        }
        Ok(Self { keypair })
    }

    /// Reads only the public `qcr1...` address without needing the password.
    pub fn read_address_only(path: &Path) -> Result<Address, WalletError> {
        let json = fs::read_to_string(path)?;
        let ks: EncryptedKeystore = serde_json::from_str(&json)?;
        if ks.version != WALLET_FORMAT_VERSION {
            return Err(WalletError::UnsupportedVersion(ks.version));
        }
        Ok(Address::decode(&ks.address)?)
    }
}

fn derive_key(
    password: &str,
    salt: &[u8],
    mem_kib: u32,
    time_cost: u32,
    lanes: u32,
) -> Result<[u8; 32], WalletError> {
    let params = Params::new(mem_kib, time_cost, lanes, Some(32)).map_err(|_| WalletError::KdfFailed)?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut out = [0u8; 32];
    argon2
        .hash_password_into(password.as_bytes(), salt, &mut out)
        .map_err(|_| WalletError::KdfFailed)?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{ALGO_ML_DSA_65, ALGO_SLH_DSA_SHAKE_128F};

    #[test]
    fn bip39_24_word_recovery_is_deterministic_for_both_algos() {
        let (w1, phrase) = Wallet::generate_with_mnemonic(ALGO_ML_DSA_65).expect("gen ml-dsa");
        assert_eq!(phrase.split_whitespace().count(), 24);
        let w1_restored = Wallet::restore_from_mnemonic(ALGO_ML_DSA_65, &phrase).expect("restore");
        assert_eq!(w1.address(), w1_restored.address());

        let (w2, phrase2) =
            Wallet::generate_with_mnemonic(ALGO_SLH_DSA_SHAKE_128F).expect("gen slh-dsa");
        assert_eq!(phrase2.split_whitespace().count(), 24);
        let w2_restored =
            Wallet::restore_from_mnemonic(ALGO_SLH_DSA_SHAKE_128F, &phrase2).expect("restore slh");
        assert_eq!(w2.address(), w2_restored.address());
    }
}
