//! QuantaCore (`QCR`) core library.
//!
//! Provides post-quantum cryptography (`ML-DSA-65`, FIPS 204), BLAKE3 hashing,
//! Bech32m crypto-agile `qcr1` addresses, Argon2id memory-hard CPU Proof-of-Work,
//! UTXO transactions, persistent blockchain storage, and a multi-threaded CPU miner.

pub mod block;
pub mod chain;
pub mod crypto;
pub mod explorer;
pub mod faucet;
pub mod miner;
pub mod p2p;
pub mod p2p_crypto;
pub mod params;
pub mod pool;
pub mod pow;
pub mod storage;
pub mod tx;
pub mod wallet;
