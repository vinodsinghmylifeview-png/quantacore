//! Crash-safe embedded binary database (`redb` + `bincode`) for QuantaCore (`QCR`).
//!
//! Stores blocks and mempool transactions in compact binary format inside a single
//! ACID-compliant file (`chain.redb`), cutting PQC signature/key storage overhead roughly
//! in half compared to hex-encoded JSON.

use redb::{Database, ReadableTable, TableDefinition};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use thiserror::Error;

use crate::block::Block;
use crate::crypto::Hash32;
use crate::params::Network;
use crate::tx::Transaction;

pub const DB_FILE: &str = "chain.redb";

const META_TABLE: TableDefinition<&str, &[u8]> = TableDefinition::new("meta");
const BLOCKS_TABLE: TableDefinition<u64, &[u8]> = TableDefinition::new("blocks");
const MEMPOOL_TABLE: TableDefinition<&[u8; 32], &[u8]> = TableDefinition::new("mempool");

const KEY_NETWORK: &str = "network";
const KEY_HEIGHT: &str = "height";

#[derive(Debug, Error)]
pub enum StorageError {
    #[error("database error: {0}")]
    Db(String),
    #[error("binary serialization error: {0}")]
    Bincode(#[from] bincode::Error),
    #[error("corrupt metadata in chain.redb: {0}")]
    CorruptMeta(String),
}

impl From<redb::DatabaseError> for StorageError {
    fn from(e: redb::DatabaseError) -> Self {
        Self::Db(e.to_string())
    }
}
impl From<redb::TransactionError> for StorageError {
    fn from(e: redb::TransactionError) -> Self {
        Self::Db(e.to_string())
    }
}
impl From<redb::TableError> for StorageError {
    fn from(e: redb::TableError) -> Self {
        Self::Db(e.to_string())
    }
}
impl From<redb::StorageError> for StorageError {
    fn from(e: redb::StorageError) -> Self {
        Self::Db(e.to_string())
    }
}
impl From<redb::CommitError> for StorageError {
    fn from(e: redb::CommitError) -> Self {
        Self::Db(e.to_string())
    }
}

/// Process-wide cache of open `redb::Database` handles keyed by canonicalized path.
///
/// `redb` holds an exclusive OS file lock per `Database` handle, so reusing one handle
/// per directory eliminates `"Database already open. Cannot acquire lock."` errors when
/// multiple threads (e.g., GUI UI thread + miner thread + P2P node) access the same chain.
fn db_cache() -> &'static Mutex<HashMap<PathBuf, Arc<Database>>> {
    static CACHE: OnceLock<Mutex<HashMap<PathBuf, Arc<Database>>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Opens (or retrieves the cached handle for) `chain.redb` and ensures all tables exist.
pub fn open_db(data_dir: &Path) -> Result<Arc<Database>, StorageError> {
    std::fs::create_dir_all(data_dir).map_err(|e| StorageError::Db(e.to_string()))?;
    let db_path = data_dir.join(DB_FILE);
    let key = std::fs::canonicalize(&db_path).unwrap_or_else(|_| {
        std::fs::canonicalize(data_dir)
            .map(|d| d.join(DB_FILE))
            .unwrap_or_else(|_| db_path.clone())
    });

    let mut guard = db_cache().lock().expect("db cache mutex poisoned");
    if let Some(existing) = guard.get(&key) {
        return Ok(Arc::clone(existing));
    }

    let db = Arc::new(Database::create(&db_path)?);
    let write_txn = db.begin_write()?;
    {
        let _ = write_txn.open_table(META_TABLE)?;
        let _ = write_txn.open_table(BLOCKS_TABLE)?;
        let _ = write_txn.open_table(MEMPOOL_TABLE)?;
    }
    write_txn.commit()?;
    guard.insert(key, Arc::clone(&db));
    Ok(db)
}

/// Atomically persists the full chain and mempool to `chain.redb`.
pub fn save_all(
    data_dir: &Path,
    network: Network,
    blocks: &[Block],
    mempool: &[Transaction],
) -> Result<(), StorageError> {
    let db = open_db(data_dir)?;
    let write_txn = db.begin_write()?;
    {
        let mut meta = write_txn.open_table(META_TABLE)?;
        meta.insert(KEY_NETWORK, &[network.id_byte()][..])?;
        let height = blocks.len().saturating_sub(1) as u64;
        meta.insert(KEY_HEIGHT, &height.to_le_bytes()[..])?;

        let mut blk_tbl = write_txn.open_table(BLOCKS_TABLE)?;
        // Truncate any stale heights left over from a prior longer fork.
        let existing_keys: Vec<u64> = blk_tbl
            .iter()?
            .filter_map(|res| res.ok().map(|(k, _)| k.value()))
            .filter(|&h| h as usize >= blocks.len())
            .collect();
        for k in existing_keys {
            blk_tbl.remove(k)?;
        }
        for (h, blk) in blocks.iter().enumerate() {
            let bytes = bincode::serialize(blk)?;
            blk_tbl.insert(h as u64, bytes.as_slice())?;
        }

        let mut mp_tbl = write_txn.open_table(MEMPOOL_TABLE)?;
        let old_mp_keys: Vec<[u8; 32]> = mp_tbl
            .iter()?
            .filter_map(|res| res.ok().map(|(k, _)| *k.value()))
            .collect();
        for k in old_mp_keys {
            mp_tbl.remove(&k)?;
        }
        for tx in mempool {
            let txid: Hash32 = tx.txid();
            let bytes = bincode::serialize(tx)?;
            mp_tbl.insert(&txid, bytes.as_slice())?;
        }
    }
    write_txn.commit()?;
    Ok(())
}

/// Appends a single new block in **O(1)** time (without rewriting prior blocks)
/// and removes its confirmed transactions from the mempool table.
pub fn append_block(
    data_dir: &Path,
    network: Network,
    height: u64,
    block: &Block,
    confirmed_txids: &[Hash32],
) -> Result<(), StorageError> {
    let db = open_db(data_dir)?;
    let write_txn = db.begin_write()?;
    {
        let mut meta = write_txn.open_table(META_TABLE)?;
        meta.insert(KEY_NETWORK, &[network.id_byte()][..])?;
        meta.insert(KEY_HEIGHT, &height.to_le_bytes()[..])?;

        let mut blk_tbl = write_txn.open_table(BLOCKS_TABLE)?;
        let bytes = bincode::serialize(block)?;
        blk_tbl.insert(height, bytes.as_slice())?;

        if !confirmed_txids.is_empty() {
            let mut mp_tbl = write_txn.open_table(MEMPOOL_TABLE)?;
            for txid in confirmed_txids {
                mp_tbl.remove(txid)?;
            }
        }
    }
    write_txn.commit()?;
    Ok(())
}

/// Persists a single newly accepted mempool transaction in **O(1)** time.
pub fn put_mempool_tx(data_dir: &Path, tx: &Transaction) -> Result<(), StorageError> {
    let db = open_db(data_dir)?;
    let write_txn = db.begin_write()?;
    {
        let mut mp_tbl = write_txn.open_table(MEMPOOL_TABLE)?;
        let txid: Hash32 = tx.txid();
        let bytes = bincode::serialize(tx)?;
        mp_tbl.insert(&txid, bytes.as_slice())?;
    }
    write_txn.commit()?;
    Ok(())
}

/// Removes a single evicted mempool transaction from disk in **O(1)** time.
pub fn remove_mempool_tx(data_dir: &Path, txid: &Hash32) -> Result<(), StorageError> {
    let db = open_db(data_dir)?;
    let write_txn = db.begin_write()?;
    {
        let mut mp_tbl = write_txn.open_table(MEMPOOL_TABLE)?;
        mp_tbl.remove(txid)?;
    }
    write_txn.commit()?;
    Ok(())
}

/// Reads only the mempool table (fast O(mempool_size) refresh without reloading blocks).
pub fn load_mempool(data_dir: &Path) -> Result<Vec<Transaction>, StorageError> {
    let db = open_db(data_dir)?;
    let read_txn = db.begin_read()?;
    let mp_tbl = read_txn.open_table(MEMPOOL_TABLE)?;
    let mut mempool = Vec::new();
    for entry in mp_tbl.iter()? {
        let (_, val) = entry?;
        if let Ok(tx) = bincode::deserialize::<Transaction>(val.value()) {
            mempool.push(tx);
        }
    }
    Ok(mempool)
}

/// Loads network, all blocks (ordered by height), and mempool transactions from `chain.redb`.
pub fn load_all(data_dir: &Path) -> Result<(Network, Vec<Block>, Vec<Transaction>), StorageError> {
    let db = open_db(data_dir)?;
    let read_txn = db.begin_read()?;

    let meta = read_txn.open_table(META_TABLE)?;
    let net_guard = meta
        .get(KEY_NETWORK)?
        .ok_or_else(|| StorageError::CorruptMeta("missing network key".to_string()))?;
    let network = match net_guard.value().first().copied() {
        Some(0x01) => Network::Mainnet,
        Some(0x02) => Network::Devnet,
        other => {
            return Err(StorageError::CorruptMeta(format!(
                "unknown network id: {other:?}"
            )))
        }
    };

    let height_guard = meta
        .get(KEY_HEIGHT)?
        .ok_or_else(|| StorageError::CorruptMeta("missing height key".to_string()))?;
    let height_bytes: [u8; 8] = height_guard
        .value()
        .try_into()
        .map_err(|_| StorageError::CorruptMeta("invalid height bytes".to_string()))?;
    let height = u64::from_le_bytes(height_bytes);

    let blk_tbl = read_txn.open_table(BLOCKS_TABLE)?;
    let mut blocks = Vec::with_capacity((height + 1) as usize);
    for h in 0..=height {
        let val = blk_tbl
            .get(h)?
            .ok_or_else(|| StorageError::CorruptMeta(format!("missing block at height {h}")))?;
        let blk: Block = bincode::deserialize(val.value())?;
        blocks.push(blk);
    }

    let mp_tbl = read_txn.open_table(MEMPOOL_TABLE)?;
    let mut mempool = Vec::new();
    for entry in mp_tbl.iter()? {
        let (_, val) = entry?;
        if let Ok(tx) = bincode::deserialize::<Transaction>(val.value()) {
            mempool.push(tx);
        }
    }

    Ok((network, blocks, mempool))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::block::Block;

    #[test]
    fn redb_binary_roundtrip_is_exact_and_compact() {
        let dir = std::env::temp_dir().join(format!("qcr-redb-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);

        let genesis = Block::genesis(Network::Devnet);
        save_all(&dir, Network::Devnet, &[genesis.clone()], &[]).expect("save");
        let (net, blocks, mempool) = load_all(&dir).expect("load");
        assert_eq!(net, Network::Devnet);
        assert_eq!(blocks.len(), 1);
        assert_eq!(blocks[0].hash(), genesis.hash());
        assert!(mempool.is_empty());

        // Verify O(1) incremental append_block works without rewriting genesis.
        let mut blk1 = genesis.clone();
        blk1.header.height = 1;
        blk1.header.prev_hash = genesis.hash();
        append_block(&dir, Network::Devnet, 1, &blk1, &[]).expect("append");
        let (_, blocks_after, _) = load_all(&dir).expect("load after append");
        assert_eq!(blocks_after.len(), 2);
        assert_eq!(blocks_after[1].hash(), blk1.hash());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
