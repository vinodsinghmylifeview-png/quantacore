//! Block header, block body, and genesis block construction for QuantaCore (`QCR`).

use serde::{Deserialize, Serialize};

use crate::crypto::{domain_hash, merkle_root, Address, Hash32, ALGO_ML_DSA_65};
use crate::params::{block_reward, Network};
use crate::pow::pow_hash;
use crate::tx::Transaction;

pub const BLOCK_VERSION: u32 = 1;

/// Fixed timestamp for the deterministic genesis block (2026-12-25T00:00:00Z).
pub const GENESIS_TIMESTAMP: u64 = 1_798_156_800;

/// Compact block header hashed by the Argon2id CPU PoW miner.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockHeader {
    pub version: u32,
    pub height: u64,
    pub prev_hash: Hash32,
    pub merkle_root: Hash32,
    pub timestamp: u64,
    pub bits: u32,
    pub nonce: u64,
}

impl BlockHeader {
    /// Canonical byte serialization used for block hashing and PoW.
    pub fn serialize(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(96);
        buf.extend_from_slice(&self.version.to_le_bytes());
        buf.extend_from_slice(&self.height.to_le_bytes());
        buf.extend_from_slice(&self.prev_hash);
        buf.extend_from_slice(&self.merkle_root);
        buf.extend_from_slice(&self.timestamp.to_le_bytes());
        buf.extend_from_slice(&self.bits.to_le_bytes());
        buf.extend_from_slice(&self.nonce.to_le_bytes());
        buf
    }

    /// Fast BLAKE3 identifier hash of the header.
    pub fn block_hash(&self) -> Hash32 {
        domain_hash("QCR-BLOCK-ID-v1", &[&self.serialize()])
    }

    /// Memory-hard Argon2id Proof-of-Work hash compared against `target(bits)`.
    pub fn pow_hash(&self, network: Network) -> Hash32 {
        pow_hash(&self.serialize(), network)
    }
}

/// Full QuantaCore block containing a header and ordered transactions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Block {
    pub header: BlockHeader,
    pub transactions: Vec<Transaction>,
}

impl Block {
    /// Computes the Merkle root over all transaction IDs in this block.
    pub fn compute_merkle_root(transactions: &[Transaction]) -> Hash32 {
        let txids: Vec<Hash32> = transactions.iter().map(|t| t.txid()).collect();
        merkle_root(&txids)
    }

    /// Returns the block's BLAKE3 identifier hash.
    pub fn hash(&self) -> Hash32 {
        self.header.block_hash()
    }

    /// Deterministic unspendable burn address for the genesis coinbase output.
    pub fn genesis_burn_address() -> Address {
        let h = domain_hash("QCR-GENESIS-BURN-v1", &[b"QuantaCore:QuantumSafe:10B"]);
        let mut pubkey_hash = [0u8; 20];
        pubkey_hash.copy_from_slice(&h[..20]);
        Address {
            algo_id: ALGO_ML_DSA_65,
            pubkey_hash,
        }
    }

    /// Builds the deterministic genesis block for the given network.
    pub fn genesis(network: Network) -> Self {
        let reward = block_reward(0, 0);
        let coinbase = Transaction::coinbase(0, reward, Self::genesis_burn_address());
        let transactions = vec![coinbase];
        let merkle = Self::compute_merkle_root(&transactions);

        let header = BlockHeader {
            version: BLOCK_VERSION,
            height: 0,
            prev_hash: [0u8; 32],
            merkle_root: merkle,
            timestamp: GENESIS_TIMESTAMP,
            bits: network.initial_bits(),
            nonce: 0,
        };

        Self {
            header,
            transactions,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::params::{DEVNET_GENESIS_HASH, MAINNET_GENESIS_HASH};

    #[test]
    fn genesis_hashes_match_locked_constants() {
        assert_eq!(
            hex::encode(Block::genesis(Network::Mainnet).hash()),
            MAINNET_GENESIS_HASH
        );
        assert_eq!(
            hex::encode(Block::genesis(Network::Devnet).hash()),
            DEVNET_GENESIS_HASH
        );
    }
}
