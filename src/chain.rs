//! Persistent UTXO blockchain state, consensus validation, and mempool.

use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};
use thiserror::Error;

use crate::block::{Block, BlockHeader, BLOCK_VERSION};
use crate::crypto::{Address, Hash32};
use crate::params::{
    block_reward, Network, COINBASE_UNIQUE_HEIGHT, DEVNET_GENESIS_HASH, MAINNET_GENESIS_HASH,
    MAX_BLOCK_BYTES, MAX_BLOCK_TXS, MAX_FUTURE_DRIFT_SECS, MAX_MEMPOOL_BYTES, MAX_MEMPOOL_TXS,
    MAX_REORG_DEPTH, MAX_SUPPLY, MIN_RELAY_FEE, RETARGET_INTERVAL,
};
use crate::pow::{block_work, hash_meets_target, retarget_bits_at_height};
use crate::storage::{self, StorageError, DB_FILE};
use crate::tx::{OutPoint, Transaction, TxError, TxInput, TxOutput, TX_VERSION};
use crate::wallet::Wallet;

const CHAIN_FILE: &str = "chain.json";
const MEMPOOL_FILE: &str = "mempool.json";
/// Number of trailing blocks used for Median Time Past (MTP) consensus validation.
const MTP_WINDOW: usize = 11;

#[derive(Debug, Error)]
pub enum ChainError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("serialization error: {0}")]
    Serde(#[from] serde_json::Error),
    #[error("storage error: {0}")]
    Storage(#[from] StorageError),
    #[error("transaction error: {0}")]
    Tx(#[from] TxError),
    #[error("block height mismatch: expected {expected}, got {got}")]
    BadHeight { expected: u64, got: u64 },
    #[error("previous block hash mismatch")]
    BadPrevHash,
    #[error("merkle root mismatch")]
    BadMerkleRoot,
    #[error("invalid proof-of-work hash for target bits 0x{0:08x}")]
    InvalidPow(u32),
    #[error("difficulty bits mismatch: expected 0x{expected:08x}, got 0x{got:08x}")]
    BadBits { expected: u32, got: u32 },
    #[error("block timestamp {got} too far in future (max {max})")]
    FutureTimestamp { got: u64, max: u64 },
    #[error("block timestamp {got} is earlier than previous block {prev}")]
    TimestampBackwards { got: u64, prev: u64 },
    #[error("block timestamp {got} is earlier than Median Time Past ({mtp})")]
    TimestampBeforeMtp { got: u64, mtp: u64 },
    #[error("block has no transactions")]
    EmptyBlock,
    #[error("block exceeds max transaction count ({MAX_BLOCK_TXS})")]
    TooManyTransactions,
    #[error("block exceeds max byte size ({got} > {MAX_BLOCK_BYTES} bytes)")]
    BlockTooLarge { got: usize },
    #[error("first transaction in block must be coinbase")]
    MissingCoinbase,
    #[error("multiple coinbase transactions in block")]
    DuplicateCoinbase,
    #[error("duplicate coinbase TxID already exists in chain history")]
    DuplicateCoinbaseTxid,
    #[error("invalid coinbase height commitment: expected {expected}, got {got}")]
    InvalidCoinbaseHeight { expected: u64, got: u64 },
    #[error("coinbase output ({got}) exceeds allowed reward + fees ({max})")]
    ExcessiveCoinbase { got: u64, max: u64 },
    #[error("transaction too large ({got} bytes > max 2 MiB) — too many small UTXOs! Run 'Consolidate UTXOs' (or `quantacore wallet consolidate`) first to merge up to 200 small UTXOs into 1 (0.01 QCR fee).")]
    TooManySmallUtxos { got: usize },
    #[error("nothing to consolidate: need at least 2 spendable UTXOs (have {have})")]
    NothingToConsolidate { have: usize },
    #[error("supply cap exceeded (max {MAX_SUPPLY} quanta)")]
    SupplyCapExceeded,
    #[error("double spend within block")]
    DoubleSpend,
    #[error("insufficient balance: need {need} quanta, have {have} spendable quanta")]
    InsufficientBalance { need: u64, have: u64 },
    #[error("amount + fee overflow")]
    Overflow,
    #[error("genesis block mismatch")]
    BadGenesis,
    #[error("transaction already in mempool")]
    AlreadyInMempool,
    #[error("transaction fee ({got} quanta) is below minimum relay fee ({min} quanta)")]
    FeeTooLow { got: u64, min: u64 },
    #[error("mempool is full ({0})")]
    MempoolFull(String),
    #[error("deep reorganization rejected (depth={depth} blocks exceeds MAX_REORG_DEPTH={max})")]
    DeepReorgRejected { depth: u64, max: u64 },
    #[error("chain data directory not initialized; run `quantacore chain init` first")]
    NotInitialized,
    #[error("network mismatch: chain is {chain}, requested {requested}")]
    NetworkMismatch { chain: Network, requested: Network },
}

/// An unspent transaction output tracked in the UTXO set.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UtxoEntry {
    pub output: TxOutput,
    pub height: u64,
    pub is_coinbase: bool,
}

/// Note-size breakdown of an address's UTXOs (similar to cash denominations).
#[derive(Debug, Clone, Copy, Default)]
pub struct UtxoSummary {
    pub spendable_count: usize,
    pub immature_count: usize,
    pub le_100_count: usize,
    pub le_2500_count: usize,
    pub le_50k_count: usize,
    pub gt_50k_count: usize,
    pub le_100_quanta: u64,
    pub le_2500_quanta: u64,
    pub le_50k_quanta: u64,
    pub gt_50k_quanta: u64,
}

/// Balance breakdown for an address.
#[derive(Debug, Clone, Copy, Default)]
pub struct Balance {
    pub spendable: u64,
    pub immature: u64,
    pub utxo_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ChainFileData {
    network: Network,
    blocks: Vec<Block>,
}

/// Full local QuantaCore blockchain + derived UTXO set + mempool.
pub struct Blockchain {
    pub network: Network,
    pub data_dir: PathBuf,
    pub blocks: Vec<Block>,
    pub utxos: HashMap<OutPoint, UtxoEntry>,
    pub coinbase_txids: HashSet<Hash32>,
    pub total_issued: u64,
    pub mempool: Vec<Transaction>,
}

impl Blockchain {
    /// Initializes a new blockchain data directory with the deterministic genesis block.
    pub fn init(data_dir: &Path, network: Network) -> Result<Self, ChainError> {
        fs::create_dir_all(data_dir)?;
        let genesis = Block::genesis(network);
        let mut chain = Self {
            network,
            data_dir: data_dir.to_path_buf(),
            blocks: Vec::new(),
            utxos: HashMap::new(),
            coinbase_txids: HashSet::new(),
            total_issued: 0,
            mempool: Vec::new(),
        };
        chain.apply_genesis(genesis)?;
        chain.save()?;
        Ok(chain)
    }

    /// Loads an existing blockchain from `chain.redb` (or auto-migrates legacy `chain.json`)
    /// and rebuilds the UTXO index.
    pub fn load(data_dir: &Path, expected_network: Option<Network>) -> Result<Self, ChainError> {
        let db_path = data_dir.join(DB_FILE);
        let chain_path = data_dir.join(CHAIN_FILE);

        let (network, blocks, mempool_txs, migrated) = if db_path.exists() {
            let (net, blks, mp) = storage::load_all(data_dir)?;
            (net, blks, mp, false)
        } else if chain_path.exists() {
            let raw = fs::read_to_string(&chain_path)?;
            let data: ChainFileData = serde_json::from_str(&raw)?;
            let mempool_path = data_dir.join(MEMPOOL_FILE);
            let mp = if mempool_path.exists() {
                fs::read_to_string(&mempool_path)
                    .ok()
                    .and_then(|s| serde_json::from_str::<Vec<Transaction>>(&s).ok())
                    .unwrap_or_default()
            } else {
                Vec::new()
            };
            (data.network, data.blocks, mp, true)
        } else {
            return Err(ChainError::NotInitialized);
        };

        if let Some(req) = expected_network {
            if network != req {
                return Err(ChainError::NetworkMismatch {
                    chain: network,
                    requested: req,
                });
            }
        }

        let mut chain = Self {
            network,
            data_dir: data_dir.to_path_buf(),
            blocks: Vec::new(),
            utxos: HashMap::new(),
            coinbase_txids: HashSet::new(),
            total_issued: 0,
            mempool: Vec::new(),
        };

        if blocks.is_empty() {
            return Err(ChainError::BadGenesis);
        }

        let total_blks = blocks.len();
        chain.apply_genesis(blocks[0].clone())?;
        for (idx, blk) in blocks.into_iter().skip(1).enumerate() {
            // Fast Merkle-root check on every historical block; full PoW/sig verification
            // on the trailing 5 blocks catches recent disk tampering without slow startup.
            let verify_full = idx + 1 + 5 >= total_blks;
            if !verify_full {
                let expected_mr = Block::compute_merkle_root(&blk.transactions);
                if blk.header.merkle_root != expected_mr {
                    return Err(ChainError::BadMerkleRoot);
                }
            }
            chain.apply_block_internal(blk, verify_full)?;
        }

        for tx in mempool_txs {
            let _ = chain.add_to_mempool(tx);
        }

        if migrated {
            chain.save()?;
        }

        Ok(chain)
    }

    /// Re-verifies every block from genesis including Argon2id PoW, Merkle roots,
    /// ML-DSA-65 signatures, difficulty retargeting, and the 10B QCR supply cap.
    pub fn verify_full_chain(&self) -> Result<(), ChainError> {
        if self.blocks.is_empty() {
            return Err(ChainError::BadGenesis);
        }
        let mut verifier = Self {
            network: self.network,
            data_dir: self.data_dir.clone(),
            blocks: Vec::new(),
            utxos: HashMap::new(),
            coinbase_txids: HashSet::new(),
            total_issued: 0,
            mempool: Vec::new(),
        };
        verifier.apply_genesis(self.blocks[0].clone())?;
        for blk in self.blocks.iter().skip(1) {
            verifier.apply_block_internal(blk.clone(), true)?;
        }
        Ok(())
    }

    /// Persists chain state and mempool atomically to the embedded binary DB (`chain.redb`).
    pub fn save(&self) -> Result<(), ChainError> {
        storage::save_all(&self.data_dir, self.network, &self.blocks, &self.mempool)?;
        Ok(())
    }

    /// Current chain height (genesis = 0).
    pub fn height(&self) -> u64 {
        self.blocks.len().saturating_sub(1) as u64
    }

    /// Current tip block.
    pub fn tip(&self) -> &Block {
        self.blocks.last().expect("chain always has genesis block")
    }

    /// Computes the **Median Time Past (MTP)** over up to the last `11` blocks.
    /// Protects difficulty retargeting against single-miner timestamp manipulation.
    pub fn median_time_past(&self) -> u64 {
        let len = self.blocks.len();
        let start = len.saturating_sub(MTP_WINDOW);
        let mut ts: Vec<u64> = self.blocks[start..]
            .iter()
            .map(|b| b.header.timestamp)
            .collect();
        ts.sort_unstable();
        ts[ts.len() / 2]
    }

    /// Cumulative Proof-of-Work across all blocks in this chain.
    pub fn total_work(&self) -> u128 {
        self.blocks
            .iter()
            .fold(0u128, |acc, b| acc.saturating_add(block_work(b.header.bits)))
    }

    /// Evaluates a candidate full chain using the **most-cumulative-work** fork choice rule.
    ///
    /// If the candidate chain is fully valid (genesis, PoW, Merkle roots, ML-DSA-65 signatures,
    /// difficulty retargets, and 10B QCR cap) AND has strictly greater cumulative work than our
    /// current chain, replaces local state atomically and re-validates the mempool.
    ///
    /// Returns `Ok(true)` if a reorganization occurred, `Ok(false)` if the current chain won.
    pub fn try_reorg(&mut self, candidate_blocks: Vec<Block>) -> Result<bool, ChainError> {
        if candidate_blocks.is_empty() {
            return Err(ChainError::BadGenesis);
        }
        let candidate_work = candidate_blocks
            .iter()
            .fold(0u128, |acc, b| acc.saturating_add(block_work(b.header.bits)));
        if candidate_work <= self.total_work() {
            return Ok(false);
        }

        // Enforce MAX_REORG_DEPTH on competing forks (initial sync from genesis has depth 0).
        if self.height() > 0 {
            let check_len = self.blocks.len().min(candidate_blocks.len());
            let mut common_height = 0u64;
            for i in 0..check_len {
                if self.blocks[i].hash() == candidate_blocks[i].hash() {
                    common_height = i as u64;
                } else {
                    break;
                }
            }
            let reorg_depth = self.height().saturating_sub(common_height);
            if reorg_depth > MAX_REORG_DEPTH {
                return Err(ChainError::DeepReorgRejected {
                    depth: reorg_depth,
                    max: MAX_REORG_DEPTH,
                });
            }
        }

        // Validate candidate chain completely in isolation before touching local state.
        let mut candidate = Self {
            network: self.network,
            data_dir: self.data_dir.clone(),
            blocks: Vec::new(),
            utxos: HashMap::new(),
            coinbase_txids: HashSet::new(),
            total_issued: 0,
            mempool: Vec::new(),
        };
        candidate.apply_genesis(candidate_blocks[0].clone())?;
        for blk in candidate_blocks.into_iter().skip(1) {
            candidate.apply_block_internal(blk, true)?;
        }

        // Keep any still-valid mempool transactions that aren't already confirmed on the new chain.
        let old_mempool = std::mem::take(&mut self.mempool);
        for tx in old_mempool {
            let _ = candidate.add_to_mempool(tx);
        }

        *self = candidate;
        self.save()?;
        Ok(true)
    }

    /// Computes the required compact difficulty `bits` for the next block.
    ///
    /// Uses exact interval accounting (no off-by-one bias):
    /// - At `height 10`: measures `blocks[0]..=blocks[9]` (`9` intervals, expected `540s`).
    /// - At `height 20, 30, ...`: measures `blocks[h-11]..=blocks[h-1]` (`10` intervals, expected `600s`).
    pub fn next_bits(&self) -> u32 {
        let next_height = self.height() + 1;
        let tip_bits = self.tip().header.bits;
        if next_height % RETARGET_INTERVAL != 0 || next_height < RETARGET_INTERVAL {
            return tip_bits;
        }
        let end_idx = (next_height - 1) as usize;
        let start_idx = next_height.saturating_sub(RETARGET_INTERVAL + 1) as usize;
        let intervals = (end_idx - start_idx) as u64;
        let start_time = self.blocks[start_idx].header.timestamp;
        let end_time = self.blocks[end_idx].header.timestamp;
        let actual_timespan = end_time.saturating_sub(start_time);
        retarget_bits_at_height(tip_bits, actual_timespan, intervals, next_height, self.network)
    }

    /// Builds a candidate block template ready for the CPU miner.
    pub fn create_block_template(&self, miner_addr: Address) -> Block {
        let next_height = self.height() + 1;
        let mut selected_txs = Vec::new();
        let mut selected_bytes = 0usize;
        let mut total_fees = 0u64;
        let mut used_outpoints: HashSet<OutPoint> = HashSet::new();

        for tx in &self.mempool {
            if selected_txs.len() + 1 >= MAX_BLOCK_TXS {
                break;
            }
            let tx_bytes = tx.serialized_size();
            // Reserve ~4 KiB headroom for the coinbase transaction.
            if selected_bytes.saturating_add(tx_bytes).saturating_add(4096) > MAX_BLOCK_BYTES {
                continue;
            }
            if tx.inputs.iter().any(|i| used_outpoints.contains(&i.prevout)) {
                continue;
            }
            if let Ok(fee) = self.validate_tx_against_utxos(tx, next_height, &self.utxos) {
                for inp in &tx.inputs {
                    used_outpoints.insert(inp.prevout);
                }
                selected_bytes = selected_bytes.saturating_add(tx_bytes);
                total_fees = total_fees.saturating_add(fee);
                selected_txs.push(tx.clone());
            }
        }

        let subsidy = block_reward(next_height, self.total_issued);
        let coinbase_value = subsidy.saturating_add(total_fees);
        let coinbase = Transaction::coinbase(next_height, coinbase_value, miner_addr);

        let mut transactions = Vec::with_capacity(1 + selected_txs.len());
        transactions.push(coinbase);
        transactions.extend(selected_txs);

        let merkle_root = Block::compute_merkle_root(&transactions);
        let now = unix_now()
            .max(self.tip().header.timestamp)
            .max(self.median_time_past());

        let header = BlockHeader {
            version: BLOCK_VERSION,
            height: next_height,
            prev_hash: self.tip().hash(),
            merkle_root,
            timestamp: now,
            bits: self.next_bits(),
            nonce: 0,
        };

        Block {
            header,
            transactions,
        }
    }

    /// Validates and appends a newly mined block in **O(1)** disk write time,
    /// updating UTXOs and pruning confirmed transactions from the mempool.
    pub fn add_block(&mut self, block: Block) -> Result<(), ChainError> {
        let included_txids: Vec<Hash32> =
            block.transactions.iter().map(|t| t.txid()).collect();
        let included_set: HashSet<Hash32> = included_txids.iter().copied().collect();
        let height = block.header.height;
        self.apply_block_internal(block, true)?;
        self.mempool.retain(|tx| !included_set.contains(&tx.txid()));
        let tip = self.tip();
        storage::append_block(&self.data_dir, self.network, height, tip, &included_txids)?;
        Ok(())
    }

    /// Merges any newly submitted transactions from `chain.redb`'s mempool table
    /// into this in-memory `Blockchain` without reloading historical blocks.
    pub fn refresh_mempool(&mut self) -> Result<usize, ChainError> {
        let disk_txs = storage::load_mempool(&self.data_dir)?;
        let mut added = 0usize;
        for tx in disk_txs {
            if self.add_to_mempool(tx).is_ok() {
                added += 1;
            }
        }
        Ok(added)
    }

    /// Computes spendable and immature balances for `addr` at the current tip height.
    pub fn balance_of(&self, addr: &Address) -> Balance {
        let height = self.height();
        let maturity = self.network.coinbase_maturity();
        let mut bal = Balance::default();

        for entry in self.utxos.values() {
            if entry.output.algo_id == addr.algo_id
                && entry.output.recipient_hash == addr.pubkey_hash
            {
                bal.utxo_count += 1;
                let confs = height.saturating_sub(entry.height);
                if entry.is_coinbase && confs < maturity {
                    bal.immature = bal.immature.saturating_add(entry.output.amount);
                } else {
                    bal.spendable = bal.spendable.saturating_add(entry.output.amount);
                }
            }
        }
        bal
    }

    /// Returns a note-size breakdown of all UTXOs owned by `addr`.
    pub fn utxo_summary_of(&self, addr: &Address) -> UtxoSummary {
        let height = self.height();
        let maturity = self.network.coinbase_maturity();
        let q = crate::params::QUANTA_PER_QCR;
        let mut s = UtxoSummary::default();

        for entry in self.utxos.values() {
            if entry.output.algo_id == addr.algo_id
                && entry.output.recipient_hash == addr.pubkey_hash
            {
                let confs = height.saturating_sub(entry.height);
                if entry.is_coinbase && confs < maturity {
                    s.immature_count += 1;
                    continue;
                }
                s.spendable_count += 1;
                let amt = entry.output.amount;
                if amt <= 100 * q {
                    s.le_100_count += 1;
                    s.le_100_quanta = s.le_100_quanta.saturating_add(amt);
                } else if amt <= 2_500 * q {
                    s.le_2500_count += 1;
                    s.le_2500_quanta = s.le_2500_quanta.saturating_add(amt);
                } else if amt <= 50_000 * q {
                    s.le_50k_count += 1;
                    s.le_50k_quanta = s.le_50k_quanta.saturating_add(amt);
                } else {
                    s.gt_50k_count += 1;
                    s.gt_50k_quanta = s.gt_50k_quanta.saturating_add(amt);
                }
            }
        }
        s
    }

    /// Consolidates up to `max_inputs` (smallest-first) spendable UTXOs owned by `wallet`
    /// into **1 single output** back to the wallet's own address.
    /// Returns `(txid, inputs_merged, consolidated_output_quanta)`.
    pub fn consolidate_utxos(
        &mut self,
        wallet: &Wallet,
        max_inputs: usize,
        fee: u64,
    ) -> Result<(Hash32, usize, u64), ChainError> {
        let sender = wallet.address();
        let next_height = self.height() + 1;
        let maturity = self.network.coinbase_maturity();
        let cap = max_inputs.clamp(2, 300);

        let mut reserved: HashSet<OutPoint> = HashSet::new();
        for tx in &self.mempool {
            for inp in &tx.inputs {
                reserved.insert(inp.prevout);
            }
        }

        let mut candidates: Vec<(OutPoint, u64)> = self
            .utxos
            .iter()
            .filter(|(op, entry)| {
                !reserved.contains(op)
                    && entry.output.algo_id == sender.algo_id
                    && entry.output.recipient_hash == sender.pubkey_hash
                    && (!entry.is_coinbase || next_height.saturating_sub(entry.height) >= maturity)
            })
            .map(|(op, e)| (*op, e.output.amount))
            .collect();

        if candidates.len() < 2 {
            return Err(ChainError::NothingToConsolidate {
                have: candidates.len(),
            });
        }

        // Smallest-first merges tiny notes together most efficiently!
        candidates.sort_by(|a, b| a.1.cmp(&b.1).then_with(|| a.0.txid.cmp(&b.0.txid)));
        candidates.truncate(cap);

        let inputs_count = candidates.len();
        let mut gathered = 0u64;
        let mut inputs = Vec::with_capacity(inputs_count);
        for (prevout, amt) in candidates {
            gathered = gathered.saturating_add(amt);
            inputs.push(TxInput {
                prevout,
                algo_id: wallet.keypair.algo_id,
                public_key: Vec::new(),
                signature: Vec::new(),
            });
        }
        if gathered <= fee {
            return Err(ChainError::InsufficientBalance {
                need: fee.saturating_add(1),
                have: gathered,
            });
        }
        let out_amount = gathered - fee;
        let mut tx = Transaction {
            version: TX_VERSION,
            inputs,
            outputs: vec![TxOutput::to_address(out_amount, sender)],
            lock_time: self.height(),
        };
        tx.sign_all(&wallet.keypair)?;
        let txid = tx.txid();
        self.add_to_mempool(tx.clone())?;
        storage::put_mempool_tx(&self.data_dir, &tx)?;
        Ok((txid, inputs_count, out_amount))
    }

    /// Creates, signs (ML-DSA-65 / SLH-DSA), validates, and adds a single-recipient transfer.
    pub fn create_and_submit_tx(
        &mut self,
        wallet: &Wallet,
        to: Address,
        amount: u64,
        fee: u64,
    ) -> Result<Hash32, ChainError> {
        self.create_and_submit_batch_tx(wallet, &[(to, amount)], fee)
    }

    /// Creates, signs, validates, and submits a **multi-output batch payment** transaction
    /// (ideal for paying multiple Mining Pool miners in a single transaction with minimal fee).
    pub fn create_and_submit_batch_tx(
        &mut self,
        wallet: &Wallet,
        recipients: &[(Address, u64)],
        fee: u64,
    ) -> Result<Hash32, ChainError> {
        if recipients.is_empty() {
            return Err(ChainError::Tx(TxError::NoOutputs));
        }
        let sender = wallet.address();
        let mut total_out = 0u64;
        for &(_, amt) in recipients {
            if amt == 0 {
                return Err(ChainError::Tx(TxError::ZeroOutput));
            }
            total_out = total_out.checked_add(amt).ok_or(ChainError::Overflow)?;
        }
        let target_total = total_out.checked_add(fee).ok_or(ChainError::Overflow)?;
        let next_height = self.height() + 1;
        let maturity = self.network.coinbase_maturity();

        // Exclude outpoints already reserved by mempool transactions.
        let mut reserved: HashSet<OutPoint> = HashSet::new();
        for tx in &self.mempool {
            for inp in &tx.inputs {
                reserved.insert(inp.prevout);
            }
        }

        // Gather spendable UTXOs owned by sender (largest-first minimizes post-quantum input count).
        let mut candidates: Vec<(OutPoint, &UtxoEntry)> = self
            .utxos
            .iter()
            .filter(|(op, entry)| {
                !reserved.contains(op)
                    && entry.output.algo_id == sender.algo_id
                    && entry.output.recipient_hash == sender.pubkey_hash
                    && (!entry.is_coinbase || next_height.saturating_sub(entry.height) >= maturity)
            })
            .map(|(op, e)| (*op, e))
            .collect();
        candidates.sort_by(|a, b| {
            b.1.output
                .amount
                .cmp(&a.1.output.amount)
                .then_with(|| a.0.txid.cmp(&b.0.txid))
        });

        let mut selected = Vec::new();
        let mut gathered = 0u64;
        for (op, entry) in candidates {
            selected.push(op);
            gathered = gathered.saturating_add(entry.output.amount);
            if gathered >= target_total {
                break;
            }
        }

        if gathered < target_total {
            return Err(ChainError::InsufficientBalance {
                need: target_total,
                have: gathered,
            });
        }

        let inputs: Vec<TxInput> = selected
            .into_iter()
            .map(|prevout| TxInput {
                prevout,
                algo_id: wallet.keypair.algo_id,
                public_key: Vec::new(),
                signature: Vec::new(),
            })
            .collect();

        let mut outputs: Vec<TxOutput> = recipients
            .iter()
            .map(|&(addr, amt)| TxOutput::to_address(amt, addr))
            .collect();
        let change = gathered - target_total;
        if change > 0 {
            outputs.push(TxOutput::to_address(change, sender));
        }

        let mut tx = Transaction {
            version: TX_VERSION,
            inputs,
            outputs,
            lock_time: self.height(),
        };
        tx.sign_all(&wallet.keypair)?;
        let txid = tx.txid();
        if let Err(e) = self.add_to_mempool(tx.clone()) {
            return match e {
                ChainError::Tx(TxError::TooLarge(got)) => {
                    Err(ChainError::TooManySmallUtxos { got })
                }
                other => Err(other),
            };
        }
        storage::put_mempool_tx(&self.data_dir, &tx)?;
        Ok(txid)
    }

    /// Validates a transaction (including mempool size cap with lowest-fee eviction
    /// and min relay fee) and inserts it into the mempool.
    pub fn add_to_mempool(&mut self, tx: Transaction) -> Result<(), ChainError> {
        let txid = tx.txid();
        if self.mempool.iter().any(|t| t.txid() == txid) {
            return Err(ChainError::AlreadyInMempool);
        }
        tx.validate_basic()?;
        if tx.is_coinbase() {
            return Err(ChainError::Tx(TxError::InvalidCoinbase));
        }
        let next_height = self.height() + 1;
        let fee = self.validate_tx_against_utxos(&tx, next_height, &self.utxos)?;
        if fee < MIN_RELAY_FEE {
            return Err(ChainError::FeeTooLow {
                got: fee,
                min: MIN_RELAY_FEE,
            });
        }

        // Prevent conflicting double-spends inside the mempool.
        let mempool_spent: HashSet<OutPoint> = self
            .mempool
            .iter()
            .flat_map(|t| t.inputs.iter().map(|i| i.prevout))
            .collect();
        if tx.inputs.iter().any(|i| mempool_spent.contains(&i.prevout)) {
            return Err(ChainError::DoubleSpend);
        }

        // If mempool is full, evict lowest-fee transaction(s) if the incoming tx pays more.
        let tx_bytes = tx.serialized_size();
        while self.mempool.len() >= MAX_MEMPOOL_TXS
            || self
                .mempool
                .iter()
                .map(|t| t.serialized_size())
                .sum::<usize>()
                .saturating_add(tx_bytes)
                > MAX_MEMPOOL_BYTES
        {
            let lowest = self
                .mempool
                .iter()
                .enumerate()
                .map(|(i, t)| {
                    let f = t
                        .inputs
                        .iter()
                        .filter_map(|inp| self.utxos.get(&inp.prevout).map(|u| u.output.amount))
                        .sum::<u64>()
                        .saturating_sub(t.total_output().unwrap_or(0));
                    (i, f)
                })
                .min_by_key(|&(_, f)| f);
            match lowest {
                Some((idx, min_fee)) if fee > min_fee => {
                    let evicted = self.mempool.remove(idx);
                    let _ = storage::remove_mempool_tx(&self.data_dir, &evicted.txid());
                }
                _ => {
                    return Err(ChainError::MempoolFull(format!(
                        "max {MAX_MEMPOOL_TXS} txs / {MAX_MEMPOOL_BYTES} bytes"
                    )));
                }
            }
        }

        self.mempool.push(tx);
        Ok(())
    }

    fn apply_genesis(&mut self, genesis: Block) -> Result<(), ChainError> {
        let expected_genesis_hex = match self.network {
            Network::Mainnet => MAINNET_GENESIS_HASH,
            Network::Devnet => DEVNET_GENESIS_HASH,
        };
        if hex::encode(genesis.hash()) != expected_genesis_hex {
            return Err(ChainError::BadGenesis);
        }
        let expected = Block::genesis(self.network);
        if genesis.header != expected.header || genesis.transactions != expected.transactions {
            return Err(ChainError::BadGenesis);
        }
        let cb = &genesis.transactions[0];
        let txid = cb.txid();
        self.coinbase_txids.insert(txid);
        for (vout, out) in cb.outputs.iter().enumerate() {
            self.utxos.insert(
                OutPoint {
                    txid,
                    vout: vout as u32,
                },
                UtxoEntry {
                    output: out.clone(),
                    height: 0,
                    is_coinbase: true,
                },
            );
            self.total_issued = self
                .total_issued
                .checked_add(out.amount)
                .ok_or(ChainError::SupplyCapExceeded)?;
        }
        self.blocks.push(genesis);
        Ok(())
    }

    fn apply_block_internal(
        &mut self,
        block: Block,
        verify_pow_and_sigs: bool,
    ) -> Result<(), ChainError> {
        let expected_height = self.height() + 1;
        if block.header.height != expected_height {
            return Err(ChainError::BadHeight {
                expected: expected_height,
                got: block.header.height,
            });
        }
        let prev = self.tip();
        if block.header.prev_hash != prev.hash() {
            return Err(ChainError::BadPrevHash);
        }
        if block.header.timestamp < prev.header.timestamp {
            return Err(ChainError::TimestampBackwards {
                got: block.header.timestamp,
                prev: prev.header.timestamp,
            });
        }
        let mtp = self.median_time_past();
        if block.header.timestamp < mtp {
            return Err(ChainError::TimestampBeforeMtp {
                got: block.header.timestamp,
                mtp,
            });
        }
        if verify_pow_and_sigs {
            let max_ts = unix_now().saturating_add(MAX_FUTURE_DRIFT_SECS);
            if block.header.timestamp > max_ts {
                return Err(ChainError::FutureTimestamp {
                    got: block.header.timestamp,
                    max: max_ts,
                });
            }
            let expected_bits = self.next_bits();
            if block.header.bits != expected_bits {
                return Err(ChainError::BadBits {
                    expected: expected_bits,
                    got: block.header.bits,
                });
            }
            let pow = block.header.pow_hash(self.network);
            if !hash_meets_target(&pow, block.header.bits) {
                return Err(ChainError::InvalidPow(block.header.bits));
            }
        }

        if block.transactions.is_empty() {
            return Err(ChainError::EmptyBlock);
        }
        if block.transactions.len() > MAX_BLOCK_TXS {
            return Err(ChainError::TooManyTransactions);
        }
        let block_bytes: usize = block.transactions.iter().map(|t| t.serialized_size()).sum();
        if block_bytes > MAX_BLOCK_BYTES {
            return Err(ChainError::BlockTooLarge { got: block_bytes });
        }
        let computed_merkle = Block::compute_merkle_root(&block.transactions);
        if block.header.merkle_root != computed_merkle {
            return Err(ChainError::BadMerkleRoot);
        }
        if !block.transactions[0].is_coinbase() {
            return Err(ChainError::MissingCoinbase);
        }
        for tx in block.transactions.iter().skip(1) {
            if tx.is_coinbase() {
                return Err(ChainError::DuplicateCoinbase);
            }
        }

        // Apply transactions against a staging UTXO set so invalid blocks never corrupt state.
        let mut temp_utxos = self.utxos.clone();
        let mut spent_in_block: HashSet<OutPoint> = HashSet::new();
        let mut total_fees = 0u64;

        for tx in block.transactions.iter().skip(1) {
            if verify_pow_and_sigs {
                tx.validate_basic()?;
            }
            let fee = self.validate_tx_against_utxos(tx, expected_height, &temp_utxos)?;
            for inp in &tx.inputs {
                if !spent_in_block.insert(inp.prevout) {
                    return Err(ChainError::DoubleSpend);
                }
                temp_utxos.remove(&inp.prevout);
            }
            let txid = tx.txid();
            for (vout, out) in tx.outputs.iter().enumerate() {
                temp_utxos.insert(
                    OutPoint {
                        txid,
                        vout: vout as u32,
                    },
                    UtxoEntry {
                        output: out.clone(),
                        height: expected_height,
                        is_coinbase: false,
                    },
                );
            }
            total_fees = total_fees.saturating_add(fee);
        }

        let coinbase = &block.transactions[0];
        if verify_pow_and_sigs {
            coinbase.validate_basic()?;
        }
        let cb_out = coinbase.total_output()?;
        let subsidy = block_reward(expected_height, self.total_issued);
        let max_cb = subsidy.saturating_add(total_fees);
        if cb_out > max_cb {
            return Err(ChainError::ExcessiveCoinbase {
                got: cb_out,
                max: max_cb,
            });
        }
        let new_issued = self
            .total_issued
            .checked_add(cb_out.saturating_sub(total_fees))
            .ok_or(ChainError::SupplyCapExceeded)?;
        if new_issued > MAX_SUPPLY {
            return Err(ChainError::SupplyCapExceeded);
        }

        let cb_txid = coinbase.txid();
        // BIP-34 style height commitment (activated at COINBASE_UNIQUE_HEIGHT on mainnet).
        if expected_height >= COINBASE_UNIQUE_HEIGHT {
            let mut expected_tag = Vec::with_capacity(15);
            expected_tag.extend_from_slice(b"QCR-CB:");
            expected_tag.extend_from_slice(&expected_height.to_le_bytes());
            if coinbase.lock_time != expected_height {
                return Err(ChainError::InvalidCoinbaseHeight {
                    expected: expected_height,
                    got: coinbase.lock_time,
                });
            }
            if coinbase.inputs[0].signature != expected_tag {
                return Err(ChainError::InvalidCoinbaseHeight {
                    expected: expected_height,
                    got: u64::MAX,
                });
            }
        }
        // BIP-30 style duplicate coinbase guard in O(1) (active immediately at all heights).
        for vout in 0..coinbase.outputs.len() {
            let op = OutPoint {
                txid: cb_txid,
                vout: vout as u32,
            };
            if temp_utxos.contains_key(&op) {
                return Err(ChainError::DuplicateCoinbaseTxid);
            }
        }
        if self.coinbase_txids.contains(&cb_txid) {
            return Err(ChainError::DuplicateCoinbaseTxid);
        }
        for (vout, out) in coinbase.outputs.iter().enumerate() {
            temp_utxos.insert(
                OutPoint {
                    txid: cb_txid,
                    vout: vout as u32,
                },
                UtxoEntry {
                    output: out.clone(),
                    height: expected_height,
                    is_coinbase: true,
                },
            );
        }

        self.utxos = temp_utxos;
        self.coinbase_txids.insert(cb_txid);
        self.total_issued = new_issued;
        self.blocks.push(block);
        Ok(())
    }

    fn validate_tx_against_utxos(
        &self,
        tx: &Transaction,
        spend_height: u64,
        utxos: &HashMap<OutPoint, UtxoEntry>,
    ) -> Result<u64, TxError> {
        let maturity = self.network.coinbase_maturity();
        let mut total_in = 0u64;

        for (i, inp) in tx.inputs.iter().enumerate() {
            let entry = utxos.get(&inp.prevout).ok_or(TxError::MissingUtxo(i))?;
            if entry.is_coinbase {
                let confs = spend_height.saturating_sub(entry.height);
                if confs < maturity {
                    return Err(TxError::ImmatureCoinbase {
                        needed: maturity,
                        have: confs,
                    });
                }
            }
            let addr = Address::from_pubkey(inp.algo_id, &inp.public_key)?;
            if addr.algo_id != entry.output.algo_id
                || addr.pubkey_hash != entry.output.recipient_hash
            {
                return Err(TxError::PubKeyMismatch(i));
            }
            total_in = total_in
                .checked_add(entry.output.amount)
                .ok_or(TxError::AmountOverflow)?;
        }

        let total_out = tx.total_output()?;
        if total_in < total_out {
            return Err(TxError::InsufficientFunds {
                inputs: total_in,
                outputs: total_out,
            });
        }
        Ok(total_in - total_out)
    }
}

/// Returns current UNIX timestamp in seconds.
pub fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
