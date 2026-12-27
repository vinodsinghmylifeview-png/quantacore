//! UTXO transaction structures, canonical hashing, signing, and verification.

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::crypto::{
    domain_hash, verify_signature, Address, CryptoError, Hash32, PqcKeypair, PubKeyHash,
    ALGO_ML_DSA_65,
};
use crate::params::MAX_TX_BYTES;

pub const TX_VERSION: u16 = 1;

#[derive(Debug, Error)]
pub enum TxError {
    #[error("crypto error: {0}")]
    Crypto(#[from] CryptoError),
    #[error("transaction has no outputs")]
    NoOutputs,
    #[error("non-coinbase transaction has no inputs")]
    NoInputs,
    #[error("coinbase transaction must have exactly one null input")]
    InvalidCoinbase,
    #[error("output amount must be greater than zero")]
    ZeroOutput,
    #[error("arithmetic overflow in transaction amounts")]
    AmountOverflow,
    #[error("transaction exceeds max allowed size ({0} bytes; try sending a smaller amount to use fewer ML-DSA-65 inputs)")]
    TooLarge(usize),
    #[error("duplicate input outpoint in transaction")]
    DuplicateInput,
    #[error("unsupported transaction version: {0}")]
    UnsupportedVersion(u16),
    #[error("input {0} signature count mismatch")]
    MissingSignature(usize),
    #[error("input {0} failed post-quantum signature verification")]
    InvalidSignature(usize),
    #[error("input {0} public key does not match referenced UTXO address")]
    PubKeyMismatch(usize),
    #[error("input {0} references missing UTXO")]
    MissingUtxo(usize),
    #[error("input spends immature coinbase (needs {needed} confirmations, has {have})")]
    ImmatureCoinbase { needed: u64, have: u64 },
    #[error("insufficient input value (inputs={inputs}, outputs={outputs})")]
    InsufficientFunds { inputs: u64, outputs: u64 },
}

/// Unique reference to a previous transaction output.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct OutPoint {
    pub txid: Hash32,
    pub vout: u32,
}

impl OutPoint {
    pub fn null() -> Self {
        Self {
            txid: [0u8; 32],
            vout: u32::MAX,
        }
    }

    pub fn is_null(&self) -> bool {
        self.txid == [0u8; 32] && self.vout == u32::MAX
    }
}

/// Transaction input spending a prior UTXO (or carrying coinbase extra data).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TxInput {
    pub prevout: OutPoint,
    /// Crypto-agile signature algorithm ID (`0x01` = ML-DSA-65).
    pub algo_id: u8,
    /// Full public key (revealed only at spend time). Empty for coinbase.
    pub public_key: Vec<u8>,
    /// Post-quantum signature bytes (or arbitrary coinbase tag bytes).
    pub signature: Vec<u8>,
}

/// Transaction output locking `amount` quanta to a versioned address hash.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TxOutput {
    pub amount: u64,
    pub algo_id: u8,
    pub recipient_hash: PubKeyHash,
}

impl TxOutput {
    pub fn to_address(amount: u64, addr: Address) -> Self {
        Self {
            amount,
            algo_id: addr.algo_id,
            recipient_hash: addr.pubkey_hash,
        }
    }

    pub fn address(&self) -> Address {
        Address {
            algo_id: self.algo_id,
            pubkey_hash: self.recipient_hash,
        }
    }
}

/// A QuantaCore UTXO transaction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Transaction {
    pub version: u16,
    pub inputs: Vec<TxInput>,
    pub outputs: Vec<TxOutput>,
    pub lock_time: u64,
}

impl Transaction {
    /// Builds a coinbase transaction paying `reward_plus_fees` to `recipient`.
    pub fn coinbase(height: u64, reward_plus_fees: u64, recipient: Address) -> Self {
        let mut tag = Vec::with_capacity(16);
        tag.extend_from_slice(b"QCR-CB:");
        tag.extend_from_slice(&height.to_le_bytes());

        Self {
            version: TX_VERSION,
            inputs: vec![TxInput {
                prevout: OutPoint::null(),
                algo_id: ALGO_ML_DSA_65,
                public_key: Vec::new(),
                signature: tag,
            }],
            outputs: vec![TxOutput::to_address(reward_plus_fees, recipient)],
            lock_time: height,
        }
    }

    /// Returns `true` if this is a coinbase transaction.
    pub fn is_coinbase(&self) -> bool {
        self.inputs.len() == 1 && self.inputs[0].prevout.is_null()
    }

    /// Computes the canonical signing digest with all signatures/public keys stripped.
    pub fn signing_digest(&self) -> Hash32 {
        let mut buf = Vec::new();
        buf.extend_from_slice(&self.version.to_le_bytes());
        buf.extend_from_slice(&(self.inputs.len() as u32).to_le_bytes());
        for inp in &self.inputs {
            buf.extend_from_slice(&inp.prevout.txid);
            buf.extend_from_slice(&inp.prevout.vout.to_le_bytes());
            buf.push(inp.algo_id);
        }
        buf.extend_from_slice(&(self.outputs.len() as u32).to_le_bytes());
        for out in &self.outputs {
            buf.extend_from_slice(&out.amount.to_le_bytes());
            buf.push(out.algo_id);
            buf.extend_from_slice(&out.recipient_hash);
        }
        buf.extend_from_slice(&self.lock_time.to_le_bytes());
        domain_hash("QCR-TX-SIG-v1", &[&buf])
    }

    /// Computes the canonical transaction ID (`txid`).
    pub fn txid(&self) -> Hash32 {
        let bytes = serde_json::to_vec(self).expect("transaction JSON serialization");
        domain_hash("QCR-TX-ID-v1", &[&bytes])
    }

    /// Serialized byte length used for size limits.
    pub fn serialized_size(&self) -> usize {
        // Use binary-equivalent estimate so JSON hex overhead doesn't falsely reject valid PQC txs.
        let mut size = 2 + 8 + 8; // version + lock_time + vec counts
        for inp in &self.inputs {
            size += 32 + 4 + 1 + inp.public_key.len() + inp.signature.len();
        }
        for _out in &self.outputs {
            size += 8 + 1 + 20;
        }
        size
    }

    /// Sums all outputs with checked arithmetic.
    pub fn total_output(&self) -> Result<u64, TxError> {
        let mut sum = 0u64;
        for out in &self.outputs {
            sum = sum.checked_add(out.amount).ok_or(TxError::AmountOverflow)?;
        }
        Ok(sum)
    }

    /// Signs every input of this non-coinbase transaction with `keypair`.
    pub fn sign_all(&mut self, keypair: &PqcKeypair) -> Result<(), TxError> {
        let digest = self.signing_digest();
        for inp in &mut self.inputs {
            inp.algo_id = keypair.algo_id;
            inp.public_key = keypair.public_key.clone();
            inp.signature = keypair.sign(&digest)?;
        }
        Ok(())
    }

    /// Performs context-free structural validation of the transaction.
    pub fn validate_basic(&self) -> Result<(), TxError> {
        if self.version != TX_VERSION {
            return Err(TxError::UnsupportedVersion(self.version));
        }
        let size = self.serialized_size();
        if size > MAX_TX_BYTES {
            return Err(TxError::TooLarge(size));
        }
        if self.outputs.is_empty() {
            return Err(TxError::NoOutputs);
        }
        for out in &self.outputs {
            if out.amount == 0 {
                return Err(TxError::ZeroOutput);
            }
        }
        let _ = self.total_output()?;

        if self.is_coinbase() {
            if self.inputs.len() != 1 || !self.inputs[0].prevout.is_null() {
                return Err(TxError::InvalidCoinbase);
            }
            return Ok(());
        }

        if self.inputs.is_empty() {
            return Err(TxError::NoInputs);
        }

        // Prevent duplicate inputs within the same transaction.
        let mut seen = std::collections::HashSet::with_capacity(self.inputs.len());
        for inp in &self.inputs {
            if inp.prevout.is_null() {
                return Err(TxError::InvalidCoinbase);
            }
            if !seen.insert(inp.prevout) {
                return Err(TxError::DuplicateInput);
            }
        }

        // Verify post-quantum signatures against the canonical signing digest.
        let digest = self.signing_digest();
        for (i, inp) in self.inputs.iter().enumerate() {
            if inp.public_key.is_empty() || inp.signature.is_empty() {
                return Err(TxError::MissingSignature(i));
            }
            if !verify_signature(inp.algo_id, &inp.public_key, &digest, &inp.signature) {
                return Err(TxError::InvalidSignature(i));
            }
        }

        Ok(())
    }
}
