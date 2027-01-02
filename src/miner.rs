//! Multi-threaded CPU miner tailored for normal Windows PCs.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::Instant;

use crate::block::Block;
use crate::params::Network;
use crate::pow::hash_meets_target;

/// Result statistics from mining a single block.
#[derive(Debug, Clone)]
pub struct MineResult {
    pub block: Block,
    pub hashes: u64,
    pub elapsed_secs: f64,
    pub hashrate_hps: f64,
}

/// Mines `template` across `threads` CPU workers until a valid Argon2id PoW nonce is found.
pub fn mine_block(template: Block, network: Network, threads: usize) -> MineResult {
    let never_stop = AtomicBool::new(false);
    mine_block_cancellable(template, network, threads, &never_stop)
        .expect("uncancellable miner always returns a valid block")
}

/// Mines `template` across `threads` CPU workers, returning `None` promptly if `stop` is set.
pub fn mine_block_cancellable(
    template: Block,
    network: Network,
    threads: usize,
    stop: &AtomicBool,
) -> Option<MineResult> {
    mine_block_cancellable_with_counter(template, network, threads, stop, None)
}

/// Mines `template` across `threads` CPU workers while optionally incrementing an external
/// shared hash counter after every hash for real-time GUI hashrate reporting.
pub fn mine_block_cancellable_with_counter(
    template: Block,
    network: Network,
    threads: usize,
    stop: &AtomicBool,
    external_hashes: Option<&AtomicU64>,
) -> Option<MineResult> {
    let workers = threads.max(1);
    let found = AtomicBool::new(false);
    let total_hashes = AtomicU64::new(0);
    let winning_block: Mutex<Option<Block>> = Mutex::new(None);
    let start = Instant::now();
    let flush_every = if external_hashes.is_some() { 1 } else { 4 };

    std::thread::scope(|scope| {
        for tid in 0..workers {
            let found_ref = &found;
            let stop_ref = stop;
            let hashes_ref = &total_hashes;
            let ext_ref = external_hashes;
            let winner_ref = &winning_block;
            let mut candidate = template.clone();
            let step = workers as u64;
            let start_nonce = tid as u64;

            scope.spawn(move || {
                let mut nonce = start_nonce;
                let mut local_count = 0u64;

                while !found_ref.load(Ordering::Relaxed) && !stop_ref.load(Ordering::Relaxed) {
                    candidate.header.nonce = nonce;
                    let hash = candidate.header.pow_hash(network);
                    local_count += 1;

                    if hash_meets_target(&hash, candidate.header.bits) {
                        if !found_ref.swap(true, Ordering::SeqCst) {
                            let mut guard = winner_ref.lock().expect("winner mutex poisoned");
                            *guard = Some(candidate);
                        }
                        break;
                    }

                    if local_count >= flush_every {
                        hashes_ref.fetch_add(local_count, Ordering::Relaxed);
                        if let Some(ext) = ext_ref {
                            ext.fetch_add(local_count, Ordering::Relaxed);
                        }
                        local_count = 0;
                    }
                    nonce = nonce.wrapping_add(step);
                }
                if local_count > 0 {
                    hashes_ref.fetch_add(local_count, Ordering::Relaxed);
                    if let Some(ext) = ext_ref {
                        ext.fetch_add(local_count, Ordering::Relaxed);
                    }
                }
            });
        }
    });

    let elapsed = start.elapsed().as_secs_f64().max(0.0001);
    let hashes = total_hashes.load(Ordering::Relaxed);
    let block = winning_block
        .into_inner()
        .expect("winner mutex poisoned")?;

    Some(MineResult {
        block,
        hashes,
        elapsed_secs: elapsed,
        hashrate_hps: hashes as f64 / elapsed,
    })
}
