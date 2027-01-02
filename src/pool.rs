//! Lightweight built-in HTTP Mining Pool Server for QuantaCore (`QCR`).
//!
//! Features:
//! - Zero consensus changes — runs alongside `quantacore-node` over P2P (`--peer 127.0.0.1:9333`).
//! - Proportional share accounting (persisted to `pool_state.json`) with configurable pool fee.
//! - Duplicate `(job_id, nonce)` share protection.
//! - Automatic block broadcast to the peer node when any miner's share meets full block difficulty.
//! - Serves a mobile-friendly Web/WASM Pool Miner dashboard at `/` (with thermal/battery-safe guidance).

use std::collections::{HashMap, HashSet};
use std::io::{Read, Write};
use std::net::{IpAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::block::Block;
use crate::chain::{unix_now, Blockchain};
use crate::crypto::Address;
use crate::p2p::{broadcast_block, sync_from_peer, sync_mempool_from_peer};
use crate::params::{format_qcr, parse_qcr, Network, COIN_NAME, COIN_TICKER};
use crate::pow::{bits_to_target, hash_meets_target, pow_hash, target_to_bits};

const POOL_STATE_FILE: &str = "pool_state.json";

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct FoundBlock {
    height: u64,
    hash: String,
    finder: String,
    reward_qcr: String,
    fee_qcr: String,
    round_shares: u64,
    timestamp: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct PayoutRecord {
    address: String,
    amount_qcr: String,
    txid: String,
    timestamp: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct PendingBlock {
    height: u64,
    hash: String,
    credits: HashMap<String, u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct PoolState {
    round_shares: HashMap<String, u64>,
    total_shares: HashMap<String, u64>,
    owed_quanta: HashMap<String, u64>,
    #[serde(default)]
    pending_blocks: Vec<PendingBlock>,
    #[serde(default)]
    paid_quanta: HashMap<String, u64>,
    #[serde(default)]
    payout_history: Vec<PayoutRecord>,
    blocks_found: Vec<FoundBlock>,
    total_accepted_shares: u64,
}

struct ActiveJob {
    job_id: u64,
    template: Block,
    block_bits: u32,
    share_bits: u32,
    header_hex: String,
    seen_nonces: HashSet<u64>,
}

struct PoolRuntime {
    network: Network,
    pool_address: Address,
    peer_addr: String,
    fee_pct: f64,
    share_factor: u64,
    admin_token: Option<String>,
    data_dir: PathBuf,
    chain: Blockchain,
    state: PoolState,
    job: ActiveJob,
    next_job_id: u64,
    submit_rate: HashMap<IpAddr, (Instant, u32)>,
}

const POOL_SUBMIT_WINDOW: Duration = Duration::from_secs(10);
const POOL_SUBMIT_MAX_PER_WINDOW: u32 = 12;

impl PoolRuntime {
    fn check_submit_rate(&mut self, ip: IpAddr) -> bool {
        let now = Instant::now();
        if self.submit_rate.len() > 2048 {
            self.submit_rate
                .retain(|_, (start, _)| now.duration_since(*start) < POOL_SUBMIT_WINDOW * 2);
        }
        let entry = self.submit_rate.entry(ip).or_insert((now, 0));
        if now.duration_since(entry.0) >= POOL_SUBMIT_WINDOW {
            *entry = (now, 1);
            true
        } else if entry.1 >= POOL_SUBMIT_MAX_PER_WINDOW {
            false
        } else {
            entry.1 += 1;
            true
        }
    }
    fn save_state(&self) {
        let path = self.data_dir.join(POOL_STATE_FILE);
        if let Ok(json) = serde_json::to_string_pretty(&self.state) {
            let tmp = path.with_extension("tmp");
            if std::fs::write(&tmp, json).is_ok() {
                let _ = std::fs::rename(&tmp, &path);
            }
        }
    }

    fn refresh_job(&mut self) {
        let _ = self.chain.refresh_mempool();
        let template = self.chain.create_block_template(self.pool_address);
        let block_bits = template.header.bits;
        let share_bits = easier_bits(block_bits, self.share_factor, self.network);
        let header_hex = hex::encode(template.header.serialize());
        let job_id = self.next_job_id;
        self.next_job_id += 1;
        self.job = ActiveJob {
            job_id,
            template,
            block_bits,
            share_bits,
            header_hex,
            seen_nonces: HashSet::new(),
        };
    }

    fn sync_and_maybe_refresh(&mut self) {
        let mut changed = false;
        match sync_from_peer(&mut self.chain, &self.peer_addr) {
            Ok((synced, reorged)) => {
                if synced > 0 || reorged {
                    changed = true;
                }
            }
            Err(e) => {
                eprintln!("Pool sync warning from {}: {e}", self.peer_addr);
            }
        }
        if let Ok(added) = sync_mempool_from_peer(&mut self.chain, &self.peer_addr) {
            if added > 0 {
                changed = true;
            }
        }
        if changed {
            self.settle_pending_blocks();
            self.refresh_job();
        }
    }

    /// Matures pending block credits into spendable `owed_quanta` after `coinbase_maturity()`
    /// confirmations, and automatically discards orphaned blocks after a reorg.
    fn settle_pending_blocks(&mut self) {
        if self.state.pending_blocks.is_empty() {
            return;
        }
        let maturity = self.network.coinbase_maturity();
        let tip_h = self.chain.height();
        let mut remaining = Vec::new();
        let mut changed = false;

        for pb in std::mem::take(&mut self.state.pending_blocks) {
            let idx = pb.height as usize;
            if idx >= self.chain.blocks.len() {
                remaining.push(pb);
                continue;
            }
            let canonical_hash = hex::encode(self.chain.blocks[idx].hash());
            if canonical_hash != pb.hash {
                println!(
                    "Pool pending block #{} orphaned by reorg (hash {} != {}); credits rolled back.",
                    pb.height,
                    &pb.hash[..pb.hash.len().min(12)],
                    &canonical_hash[..canonical_hash.len().min(12)]
                );
                changed = true;
                continue;
            }
            if tip_h.saturating_sub(pb.height) >= maturity {
                for (addr, q) in pb.credits {
                    *self.state.owed_quanta.entry(addr).or_insert(0) += q;
                }
                println!("Pool block #{} matured ({maturity} conf) — credits moved to Owed.", pb.height);
                changed = true;
            } else {
                remaining.push(pb);
            }
        }
        self.state.pending_blocks = remaining;
        if changed {
            self.save_state();
        }
    }

    fn pending_for(&self, addr: &str) -> u64 {
        self.state
            .pending_blocks
            .iter()
            .filter_map(|pb| pb.credits.get(addr).copied())
            .sum()
    }

    fn submit_share(&mut self, job_id: u64, nonce: u64, miner_addr_str: &str) -> (u16, String) {
        let miner_addr = match Address::decode(miner_addr_str.trim()) {
            Ok(a) => a.encode(),
            Err(e) => {
                return (
                    400,
                    serde_json::json!({ "ok": false, "error": format!("invalid address: {e}") })
                        .to_string(),
                )
            }
        };

        if job_id != self.job.job_id {
            return (
                409,
                serde_json::json!({ "ok": false, "error": "stale job_id; fetch /api/pool/work" })
                    .to_string(),
            );
        }
        if self.job.seen_nonces.contains(&nonce) {
            return (
                400,
                serde_json::json!({ "ok": false, "error": "duplicate share nonce" }).to_string(),
            );
        }

        let mut candidate = self.job.template.clone();
        candidate.header.nonce = nonce;
        let hdr_bytes = candidate.header.serialize();
        let h = pow_hash(&hdr_bytes, self.network);

        if !hash_meets_target(&h, self.job.share_bits) {
            return (
                400,
                serde_json::json!({ "ok": false, "error": "share does not meet target" })
                    .to_string(),
            );
        }

        // Only reserve the nonce AFTER the share passes Argon2id PoW validation.
        if !self.job.seen_nonces.insert(nonce) {
            return (
                400,
                serde_json::json!({ "ok": false, "error": "duplicate share nonce" }).to_string(),
            );
        }

        // Valid share! Credit miner.
        *self.state.round_shares.entry(miner_addr.clone()).or_insert(0) += 1;
        *self.state.total_shares.entry(miner_addr.clone()).or_insert(0) += 1;
        self.state.total_accepted_shares += 1;

        let mut is_block = false;
        let mut block_height = None;

        // If this share also meets full network difficulty, submit the real block!
        if hash_meets_target(&h, self.job.block_bits) {
            let blk_h = candidate.header.height;
            let blk_hash = hex::encode(candidate.hash());
            let reward = candidate
                .transactions
                .first()
                .and_then(|t| t.outputs.first())
                .map(|o| o.amount)
                .unwrap_or(0);
            let ts = candidate.header.timestamp;

            let outcomes = broadcast_block(&[self.peer_addr.clone()], self.network, &candidate);
            let accepted = outcomes.iter().any(|(_, r)| r.is_ok());
            if accepted {
                is_block = true;
                block_height = Some(blk_h);
                let _ = self.chain.add_block(candidate);

                // Hold block reward credits in `pending_blocks` until coinbase_maturity() confirmations
                // so orphaned blocks after a reorg are automatically rolled back with zero pool loss.
                let total_round: u64 = self.state.round_shares.values().sum();
                let fee_quanta = ((reward as f64) * (self.fee_pct / 100.0)).round() as u64;
                let distributable = reward.saturating_sub(fee_quanta);
                let mut credits: HashMap<String, u64> = HashMap::new();
                if total_round > 0 {
                    for (addr, sh) in &self.state.round_shares {
                        let payout = ((distributable as u128) * (*sh as u128)
                            / (total_round as u128)) as u64;
                        if payout > 0 {
                            *credits.entry(addr.clone()).or_insert(0) += payout;
                        }
                    }
                }
                if fee_quanta > 0 {
                    *credits.entry(self.pool_address.encode()).or_insert(0) += fee_quanta;
                }
                self.state.pending_blocks.push(PendingBlock {
                    height: blk_h,
                    hash: blk_hash.clone(),
                    credits,
                });

                self.state.blocks_found.insert(
                    0,
                    FoundBlock {
                        height: blk_h,
                        hash: blk_hash,
                        finder: miner_addr.clone(),
                        reward_qcr: format_qcr(reward),
                        fee_qcr: format_qcr(fee_quanta),
                        round_shares: total_round,
                        timestamp: ts,
                    },
                );
                if self.state.blocks_found.len() > 50 {
                    self.state.blocks_found.pop();
                }
                self.state.round_shares.clear();
                self.refresh_job();
                println!("POOL FOUND BLOCK #{blk_h} by {miner_addr} ({total_round} round shares)!");
            } else {
                eprintln!("Pool block #{blk_h} rejected by peer; refreshing job.");
                self.sync_and_maybe_refresh();
            }
        }

        self.save_state();

        let my_round = self.state.round_shares.get(&miner_addr).copied().unwrap_or(0);
        let my_owed = self.state.owed_quanta.get(&miner_addr).copied().unwrap_or(0);
        (
            200,
            serde_json::json!({
                "ok": true,
                "accepted": true,
                "is_block": is_block,
                "block_height": block_height,
                "my_round_shares": my_round,
                "my_owed_qcr": format_qcr(my_owed)
            })
            .to_string(),
        )
    }

    fn mark_paid(
        &mut self,
        admin_token: &str,
        miner_addr: &str,
        amount_qcr: &str,
        txid: &str,
    ) -> (u16, String) {
        let res = apply_mark_paid(
            &mut self.state,
            self.admin_token.as_deref(),
            admin_token,
            miner_addr,
            amount_qcr,
            txid,
        );
        if res.0 == 200 {
            self.save_state();
        }
        res
    }
}

fn apply_mark_paid(
    state: &mut PoolState,
    expected_token: Option<&str>,
    provided_token: &str,
    miner_addr: &str,
    amount_qcr: &str,
    txid: &str,
) -> (u16, String) {
    let expected = match expected_token {
        Some(t) if !t.is_empty() => t,
        _ => {
            return (
                403,
                serde_json::json!({ "ok": false, "error": "admin payouts disabled (start pool with --admin-token)" })
                    .to_string(),
            )
        }
    };
    if provided_token != expected {
        return (
            403,
            serde_json::json!({ "ok": false, "error": "invalid admin_token" }).to_string(),
        );
    }
    let addr = match Address::decode(miner_addr.trim()) {
        Ok(a) => a.encode(),
        Err(e) => {
            return (
                400,
                serde_json::json!({ "ok": false, "error": format!("invalid address: {e}") })
                    .to_string(),
            )
        }
    };
    let amount = match parse_qcr(amount_qcr) {
        Ok(a) if a > 0 => a,
        _ => {
            return (
                400,
                serde_json::json!({ "ok": false, "error": "invalid amount_qcr" }).to_string(),
            )
        }
    };
    let txid_clean = txid.trim();
    if txid_clean.len() != 64 || !txid_clean.bytes().all(|b| b.is_ascii_hexdigit()) {
        return (
            400,
            serde_json::json!({ "ok": false, "error": "txid must be a valid 64-character hex string" })
                .to_string(),
        );
    }
    let owed = state.owed_quanta.get(&addr).copied().unwrap_or(0);
    if amount > owed {
        return (
            400,
            serde_json::json!({
                "ok": false,
                "error": format!("amount exceeds owed balance (owed={} QCR)", format_qcr(owed))
            })
            .to_string(),
        );
    }

    let remaining = owed - amount;
    state.owed_quanta.insert(addr.clone(), remaining);
    let total_paid = state.paid_quanta.get(&addr).copied().unwrap_or(0) + amount;
    state.paid_quanta.insert(addr.clone(), total_paid);
    state.payout_history.insert(
        0,
        PayoutRecord {
            address: addr.clone(),
            amount_qcr: format_qcr(amount),
            txid: txid.trim().to_string(),
            timestamp: unix_now(),
        },
    );
    if state.payout_history.len() > 100 {
        state.payout_history.pop();
    }

    (
        200,
        serde_json::json!({
            "ok": true,
            "address": addr,
            "paid_now_qcr": format_qcr(amount),
            "remaining_owed_qcr": format_qcr(remaining),
            "total_paid_qcr": format_qcr(total_paid),
            "txid": txid.trim()
        })
        .to_string(),
    )
}

/// Computes an easier compact target (`network_target * factor`, clamped to `pow_limit_bits`).
pub fn easier_bits(block_bits: u32, factor: u64, network: Network) -> u32 {
    if factor <= 1 {
        return block_bits;
    }
    let target = bits_to_target(block_bits);
    let mut prod = [0u8; 40]; // 32 bytes * u64 fits easily in 40 bytes
    let f = factor as u128;
    let mut carry = 0u128;
    for i in (0..32).rev() {
        let cur = (target[i] as u128) * f + carry;
        prod[i + 8] = (cur & 0xff) as u8;
        carry = cur >> 8;
    }
    let mut rem = carry;
    for i in (0..8).rev() {
        prod[i] = (rem & 0xff) as u8;
        rem >>= 8;
    }

    let limit = bits_to_target(network.pow_limit_bits());
    // If overflow above 32 bytes, clamp to pow_limit_bits.
    if prod[..8].iter().any(|&b| b != 0) {
        return network.pow_limit_bits();
    }
    let mut scaled = [0u8; 32];
    scaled.copy_from_slice(&prod[8..40]);
    if scaled > limit {
        network.pow_limit_bits()
    } else {
        target_to_bits(&scaled)
    }
}

/// Starts the lightweight HTTP Mining Pool server at `bind_addr`.
pub fn run_pool(
    data_dir: &Path,
    bind_addr: &str,
    peer_addr: &str,
    pool_address_str: &str,
    network: Network,
    fee_pct: f64,
    share_factor: u64,
    admin_token: Option<String>,
) -> std::io::Result<()> {
    let pool_address = Address::decode(pool_address_str.trim())
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e.to_string()))?;
    let fee_pct = fee_pct.clamp(0.0, 20.0);
    let share_factor = share_factor.clamp(1, 1024);

    std::fs::create_dir_all(data_dir)?;
    let mut chain = match Blockchain::load(data_dir, Some(network)) {
        Ok(c) => c,
        Err(_) => Blockchain::init(data_dir, network)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e.to_string()))?,
    };
    let _ = sync_from_peer(&mut chain, peer_addr);

    let state_path = data_dir.join(POOL_STATE_FILE);
    let state: PoolState = std::fs::read_to_string(&state_path)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default();

    let template = chain.create_block_template(pool_address);
    let block_bits = template.header.bits;
    let share_bits = easier_bits(block_bits, share_factor, network);
    let header_hex = hex::encode(template.header.serialize());

    let rt = Arc::new(Mutex::new(PoolRuntime {
        network,
        pool_address,
        peer_addr: peer_addr.to_string(),
        fee_pct,
        share_factor,
        admin_token,
        data_dir: data_dir.to_path_buf(),
        chain,
        state,
        job: ActiveJob {
            job_id: 1,
            template,
            block_bits,
            share_bits,
            header_hex,
            seen_nonces: HashSet::new(),
        },
        next_job_id: 2,
        submit_rate: HashMap::new(),
    }));

    // Background sync loop keeps the pool job fresh every 3 seconds.
    let bg = Arc::clone(&rt);
    std::thread::spawn(move || loop {
        std::thread::sleep(Duration::from_secs(3));
        if let Ok(mut guard) = bg.lock() {
            guard.sync_and_maybe_refresh();
        }
    });

    let listener = TcpListener::bind(bind_addr)?;
    println!("{COIN_NAME} ({COIN_TICKER}) Mining Pool listening at http://{bind_addr}");
    println!("  Network      : {network}");
    println!("  Sync Peer    : {peer_addr}");
    println!("  Pool Address : {}", pool_address.encode());
    println!("  Pool Fee     : {fee_pct:.2}%");
    println!("  Share Factor : {share_factor}x easier than block target");
    println!("  Dashboard    : http://{bind_addr}/");

    const MAX_HTTP_CONNS: usize = 64;
    const MAX_HTTP_PER_IP: usize = 16;
    let active_total = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let active_per_ip: Arc<Mutex<HashMap<IpAddr, usize>>> = Arc::new(Mutex::new(HashMap::new()));

    for incoming in listener.incoming() {
        if let Ok(stream) = incoming {
            if active_total.load(std::sync::atomic::Ordering::Relaxed) >= MAX_HTTP_CONNS {
                continue;
            }
            let conn_ip = stream.peer_addr().ok().map(|a| a.ip());
            if let Some(ip) = conn_ip {
                let mut map = active_per_ip.lock().unwrap();
                let cnt = map.entry(ip).or_insert(0);
                if *cnt >= MAX_HTTP_PER_IP {
                    continue;
                }
                *cnt += 1;
            }
            active_total.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let shared = Arc::clone(&rt);
            let total_clone = Arc::clone(&active_total);
            let per_ip_clone = Arc::clone(&active_per_ip);
            std::thread::spawn(move || {
                let _ = handle_pool_http(stream, shared);
                total_clone.fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
                if let Some(ip) = conn_ip {
                    let mut map = per_ip_clone.lock().unwrap();
                    if let Some(c) = map.get_mut(&ip) {
                        *c = c.saturating_sub(1);
                        if *c == 0 {
                            map.remove(&ip);
                        }
                    }
                }
            });
        }
    }
    Ok(())
}

fn read_http(stream: &mut TcpStream) -> std::io::Result<(String, String, Vec<u8>, Option<IpAddr>)> {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let deadline = Instant::now() + Duration::from_secs(15);
    let mut data = Vec::with_capacity(2048);
    let mut chunk = [0u8; 2048];
    let header_end;
    loop {
        if Instant::now() >= deadline {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "HTTP request deadline exceeded",
            ));
        }
        let n = stream.read(&mut chunk)?;
        if n == 0 {
            return Ok((String::new(), String::new(), Vec::new(), None));
        }
        data.extend_from_slice(&chunk[..n]);
        if let Some(pos) = data.windows(4).position(|w| w == b"\r\n\r\n") {
            header_end = pos + 4;
            break;
        }
        if data.len() > 32 * 1024 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "headers too large",
            ));
        }
    }
    let head = String::from_utf8_lossy(&data[..header_end]).to_string();
    let mut parts = head.lines().next().unwrap_or("").split_whitespace();
    let method = parts.next().unwrap_or("GET").to_string();
    let path = parts.next().unwrap_or("/").to_string();
    let forwarded_ip: Option<IpAddr> = head.lines().find_map(|l| {
        let (k, v) = l.split_once(':')?;
        if k.trim().eq_ignore_ascii_case("x-forwarded-for") {
            v.split(',').next()?.trim().parse().ok()
        } else {
            None
        }
    });
    let cl: usize = head
        .lines()
        .find_map(|l| {
            let (k, v) = l.split_once(':')?;
            if k.trim().eq_ignore_ascii_case("content-length") {
                v.trim().parse().ok()
            } else {
                None
            }
        })
        .unwrap_or(0)
        .min(64 * 1024);

    let mut body = data[header_end..].to_vec();
    while body.len() < cl {
        if Instant::now() >= deadline {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "HTTP request deadline exceeded",
            ));
        }
        let n = stream.read(&mut chunk)?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&chunk[..n]);
    }
    body.truncate(cl);
    Ok((method, path, body, forwarded_ip))
}

fn handle_pool_http(mut stream: TcpStream, rt: Arc<Mutex<PoolRuntime>>) -> std::io::Result<()> {
    let peer_ip = stream.peer_addr().ok().map(|a| a.ip());
    let (method, path, req_body, forwarded_ip) = read_http(&mut stream)?;
    // Trust X-Forwarded-For only from a local reverse proxy (loopback, e.g. Caddy on 127.0.0.1).
    let client_ip = if peer_ip.map(|ip| ip.is_loopback()).unwrap_or(false) {
        forwarded_ip.or(peer_ip)
    } else {
        peer_ip
    };
    if path.is_empty() {
        return Ok(());
    }
    if method.eq_ignore_ascii_case("OPTIONS") {
        let resp = "HTTP/1.1 204 No Content\r\nAccess-Control-Allow-Origin: *\r\nAccess-Control-Allow-Methods: GET, POST, OPTIONS\r\nAccess-Control-Allow-Headers: Content-Type\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        stream.write_all(resp.as_bytes())?;
        return stream.flush();
    }
    let route = path.split('?').next().unwrap_or(&path);

    let (status, ct, body): (u16, &'static str, Vec<u8>) = match route {
        "/" | "/index.html" => (200, "text/html; charset=utf-8", render_pool_html().into_bytes()),
        "/logo.svg" => (
            200,
            "image/svg+xml",
            include_str!("../assets/quantacore-logo.svg")
                .as_bytes()
                .to_vec(),
        ),
        "/pool-wasm/quantacore_wasm.js" => {
            serve_wasm_file("quantacore_wasm.js", "application/javascript; charset=utf-8")
        }
        "/pool-wasm/quantacore_wasm_bg.wasm" => {
            serve_wasm_file("quantacore_wasm_bg.wasm", "application/wasm")
        }
        "/api/pool/status" => {
            let guard = rt.lock().unwrap();
            let total_round: u64 = guard.state.round_shares.values().sum();
            let pool_addr_str = guard.pool_address.encode();
            let mut miners: Vec<serde_json::Value> = guard
                .state
                .total_shares
                .iter()
                .filter(|(addr, _)| *addr != &pool_addr_str)
                .map(|(addr, &tot)| {
                    serde_json::json!({
                        "address": addr,
                        "round_shares": guard.state.round_shares.get(addr).copied().unwrap_or(0),
                        "total_shares": tot,
                        "owed_qcr": format_qcr(guard.state.owed_quanta.get(addr).copied().unwrap_or(0)),
                        "pending_qcr": format_qcr(guard.pending_for(addr)),
                        "paid_qcr": format_qcr(guard.state.paid_quanta.get(addr).copied().unwrap_or(0))
                    })
                })
                .collect();
            miners.sort_by(|a, b| {
                b["total_shares"]
                    .as_u64()
                    .unwrap_or(0)
                    .cmp(&a["total_shares"].as_u64().unwrap_or(0))
            });
            miners.truncate(200);
            let json = serde_json::json!({
                "version": "0.16.0",
                "network": guard.network.name(),
                "height": guard.chain.height(),
                "pool_address": guard.pool_address.encode(),
                "fee_pct": guard.fee_pct,
                "share_factor": guard.share_factor,
                "network_bits": format!("0x{:08x}", guard.job.block_bits),
                "share_bits": format!("0x{:08x}", guard.job.share_bits),
                "total_round_shares": total_round,
                "total_accepted_shares": guard.state.total_accepted_shares,
                "active_miners": guard.state.round_shares.len(),
                "blocks_found_count": guard.state.blocks_found.len(),
                "recent_blocks": guard.state.blocks_found,
                "recent_payouts": guard.state.payout_history,
                "miners": miners
            })
            .to_string();
            (200, "application/json", json.into_bytes())
        }
        "/api/pool/work" => {
            let guard = rt.lock().unwrap();
            let json = serde_json::json!({
                "job_id": guard.job.job_id,
                "height": guard.job.template.header.height,
                "network": guard.network.name(),
                "network_id": guard.network.id_byte(),
                "header_hex": guard.job.header_hex,
                "block_bits": guard.job.block_bits,
                "share_bits": guard.job.share_bits,
                "argon2_mem_kib": guard.network.pow_memory_kib(),
                "argon2_time_cost": guard.network.pow_time_cost(),
                "argon2_lanes": guard.network.pow_lanes()
            })
            .to_string();
            (200, "application/json", json.into_bytes())
        }
        "/api/pool/owed" => {
            let guard = rt.lock().unwrap();
            let pool_addr_str = guard.pool_address.encode();
            let mut owed_list: Vec<(u64, serde_json::Value)> = guard
                .state
                .owed_quanta
                .iter()
                .filter(|(addr, &q)| q > 0 && *addr != &pool_addr_str)
                .map(|(addr, &q)| {
                    (
                        q,
                        serde_json::json!({
                            "address": addr,
                            "owed_qcr": format_qcr(q),
                            "paid_qcr": format_qcr(guard.state.paid_quanta.get(addr).copied().unwrap_or(0))
                        }),
                    )
                })
                .collect();
            owed_list.sort_by(|a, b| b.0.cmp(&a.0));
            let miners: Vec<serde_json::Value> = owed_list.into_iter().map(|(_, v)| v).collect();
            let json = serde_json::json!({
                "pool_address": pool_addr_str,
                "count": miners.len(),
                "miners": miners
            })
            .to_string();
            (200, "application/json", json.into_bytes())
        }
        "/api/pool/submit" if method.eq_ignore_ascii_case("POST") => {
            #[derive(Deserialize)]
            struct ShareReq {
                job_id: u64,
                nonce: u64,
                address: String,
            }
            match serde_json::from_slice::<ShareReq>(&req_body) {
                Ok(req) => {
                    let mut guard = rt.lock().unwrap();
                    if let Some(ip) = client_ip {
                        if !guard.check_submit_rate(ip) {
                            return write_pool_resp(
                                &mut stream,
                                429,
                                "application/json",
                                serde_json::json!({
                                    "ok": false,
                                    "error": "rate limit exceeded; slow down share submissions"
                                })
                                .to_string()
                                .as_bytes(),
                            );
                        }
                    }
                    let (s, b) = guard.submit_share(req.job_id, req.nonce, &req.address);
                    (s, "application/json", b.into_bytes())
                }
                Err(e) => (
                    400,
                    "application/json",
                    serde_json::json!({ "ok": false, "error": format!("invalid JSON: {e}") })
                        .to_string()
                        .into_bytes(),
                ),
            }
        }
        "/api/pool/mark-paid" if method.eq_ignore_ascii_case("POST") => {
            #[derive(Deserialize)]
            struct PaidReq {
                admin_token: String,
                address: String,
                amount_qcr: String,
                #[serde(default)]
                txid: String,
            }
            match serde_json::from_slice::<PaidReq>(&req_body) {
                Ok(req) => {
                    let mut guard = rt.lock().unwrap();
                    let (s, b) = guard.mark_paid(
                        &req.admin_token,
                        &req.address,
                        &req.amount_qcr,
                        &req.txid,
                    );
                    (s, "application/json", b.into_bytes())
                }
                Err(e) => (
                    400,
                    "application/json",
                    serde_json::json!({ "ok": false, "error": format!("invalid JSON: {e}") })
                        .to_string()
                        .into_bytes(),
                ),
            }
        }
        _ if route.starts_with("/api/pool/miner/") => {
            let addr = route["/api/pool/miner/".len()..].trim();
            let guard = rt.lock().unwrap();
            let json = serde_json::json!({
                "address": addr,
                "round_shares": guard.state.round_shares.get(addr).copied().unwrap_or(0),
                "total_shares": guard.state.total_shares.get(addr).copied().unwrap_or(0),
                "owed_qcr": format_qcr(guard.state.owed_quanta.get(addr).copied().unwrap_or(0)),
                "paid_qcr": format_qcr(guard.state.paid_quanta.get(addr).copied().unwrap_or(0))
            })
            .to_string();
            (200, "application/json", json.into_bytes())
        }
        _ => (
            404,
            "application/json",
            br#"{"error":"not found"}"#.to_vec(),
        ),
    };

    write_pool_resp(&mut stream, status, ct, &body)
}

fn write_pool_resp(
    stream: &mut TcpStream,
    status: u16,
    ct: &'static str,
    body: &[u8],
) -> std::io::Result<()> {
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        409 => "Conflict",
        429 => "Too Many Requests",
        _ => "Internal Server Error",
    };
    let header = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nAccess-Control-Allow-Origin: *\r\nAccess-Control-Allow-Methods: GET, POST, OPTIONS\r\nAccess-Control-Allow-Headers: Content-Type\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(header.as_bytes())?;
    stream.write_all(body)?;
    stream.flush()
}

fn serve_wasm_file(name: &str, ct: &'static str) -> (u16, &'static str, Vec<u8>) {
    for p in [
        PathBuf::from("wallet").join("pkg").join(name),
        PathBuf::from("/opt/quantacore/wallet/pkg").join(name),
    ] {
        if let Ok(bytes) = std::fs::read(p) {
            return (200, ct, bytes);
        }
    }
    (
        404,
        "application/json",
        br#"{"error":"wasm asset not found"}"#.to_vec(),
    )
}

fn render_pool_html() -> String {
    r##"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>QuantaCore (QCR) Mining Pool &amp; Web Miner</title>
<link rel="icon" type="image/svg+xml" href="/logo.svg" />
<style>
  :root { color-scheme: dark; }
  * { box-sizing: border-box; }
  html, body { margin: 0; max-width: 100%; overflow-x: hidden; font-family: system-ui, -apple-system, Segoe UI, sans-serif; background: #0b0f17; color: #e6edf3; }
  .wrap { max-width: 1280px; margin: 0 auto; padding: 14px; }
  h1 { margin: 0 0 4px; color: #5ad2ff; font-size: 22px; display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
  .sub { color: #8b949e; font-size: 12px; margin-bottom: 14px; }
  .cards { display: grid; grid-template-columns: repeat(auto-fit, minmax(120px, 1fr)); gap: 8px; margin-bottom: 14px; }
  .card { background: #141b29; border: 1px solid #243047; border-radius: 12px; padding: 12px; margin-bottom: 12px; max-width: 100%; overflow: hidden; }
  .table-wrap { width: 100%; overflow-x: auto; -webkit-overflow-scrolling: touch; }
  .pager { display: flex; justify-content: space-between; align-items: center; margin-top: 8px; font-size: 12px; color: #8b949e; }
  .pager button { background: #212b3d; padding: 6px 12px; font-size: 12px; }
  .pager button:disabled { opacity: 0.4; cursor: default; }
  .k { color: #8b949e; font-size: 11px; text-transform: uppercase; letter-spacing: .04em; margin-bottom: 4px; }
  .v { font-size: 15px; font-weight: 600; font-family: ui-monospace, monospace; }
  input { width: 100%; box-sizing: border-box; background: #0e1420; border: 1px solid #2a3954; color: #e6edf3; border-radius: 8px; padding: 10px 12px; font-family: ui-monospace, monospace; font-size: 13px; }
  button { background: #1f6feb; color: #fff; border: 0; border-radius: 8px; padding: 10px 16px; font-weight: 600; cursor: pointer; }
  button.stop { background: #9e2a2b; }
  button.sec { background: #212b3d; border: 1px solid #303d55; color: #e6edf3; }
  button.sec:hover { border-color: #5ad2ff; }
  button.mini { padding: 4px 8px; font-size: 11px; border-radius: 6px; font-weight: 600; }
  a.txlink { color: #5ad2ff; text-decoration: none; }
  a.txlink:hover { text-decoration: underline; }
  table { width: 100%; border-collapse: collapse; font-size: 12px; font-family: ui-monospace, monospace; min-width: 420px; }
  th, td { text-align: left; padding: 8px 8px; border-bottom: 1px solid #1e2738; white-space: nowrap; }
  th { color: #8b949e; font-family: system-ui, sans-serif; }
  @media (max-width: 600px) {
    .wrap { padding: 10px; }
    h1 { font-size: 19px; }
    th, td { padding: 7px 6px; font-size: 11px; }
  }
  .ok { color: #56d364; } .warn { color: #e3b341; } .err { color: #f85149; } .mono { font-family: ui-monospace, monospace; font-size: 12px; }
</style>
</head>
<body>
<div class="wrap">
  <h1><img src="/logo.svg" alt="QCR" style="width:32px;height:32px;border-radius:8px;" />QuantaCore (QCR) Mining Pool</h1>
  <div class="sub">Combine hashrate across PC &amp; Mobile &bull; Proportional Share Rewards &bull; Argon2id PoW (Web/WASM Miner)</div>

  <div class="cards">
    <div class="card" style="margin:0"><div class="k">Height</div><div class="v" id="pHeight">-</div></div>
    <div class="card" style="margin:0"><div class="k">Active Miners</div><div class="v" id="pMiners">-</div></div>
    <div class="card" style="margin:0"><div class="k">Round Shares</div><div class="v" id="pRound">-</div></div>
    <div class="card" style="margin:0"><div class="k">Blocks Found</div><div class="v" id="pBlocks">-</div></div>
    <div class="card" style="margin:0"><div class="k">Pool Fee</div><div class="v" id="pFee">-</div></div>
    <div class="card" style="margin:0"><div class="k">Share Target</div><div class="v" id="pFactor">-</div></div>
  </div>

  <div class="card">
    <div class="k">Web / Mobile Pool Miner (100% Real Argon2id Shares)</div>
    <p style="font-size:12px;color:#8b949e;margin:4px 0 10px;">
      Tip for phones: keep screen ON while charging to avoid battery drain or overheating.
    </p>
    <input id="minerAddr" placeholder="Enter your qcr1... wallet address" />
    <div style="display:flex;gap:8px;align-items:center;margin-top:10px;flex-wrap:wrap;">
      <button id="mineBtn" onclick="toggleMine()">&#9654; Start Pool Mining</button>
      <button class="sec" onclick="shareMinerOnX()">&#120143; Share on X</button>
      <button class="sec" onclick="copyShareLink(this)">Copy Share Link</button>
      <span class="mono" id="mineStats">IDLE | 0.0 H/s | Accepted: 0 | Owed: 0.00000000 QCR</span>
    </div>
    <div id="mineLog" class="mono" style="margin-top:8px;color:#8b949e;">Ready.</div>
  </div>

  <div class="card">
    <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px;margin-bottom:8px;">
      <div class="k" style="margin:0;">Pool Miners Leaderboard</div>
      <div style="display:flex;gap:6px;flex-wrap:wrap;align-items:center;">
        <button class="sec mini" id="fltAll" onclick="setMinerFilter('all')">All</button>
        <button class="sec mini" id="fltPending" onclick="setMinerFilter('pending')">Pending (QCR)</button>
        <button class="sec mini" id="fltOwed" onclick="setMinerFilter('owed')">Owed (QCR)</button>
        <button class="sec mini" id="fltPaid" onclick="setMinerFilter('paid')">Paid (QCR)</button>
      </div>
    </div>
    <div class="table-wrap">
      <table>
        <thead><tr><th>#</th><th>Address</th><th>Round</th><th>Total</th><th>Pending (QCR)</th><th>Owed (QCR)</th><th>Paid (QCR)</th><th>Share</th></tr></thead>
        <tbody id="minerRows"><tr><td colspan="8">No shares submitted yet.</td></tr></tbody>
      </table>
    </div>
    <div class="pager">
      <button id="minerPrev" onclick="minerPage(-1)">&larr; Back</button>
      <span id="minerInfo">-</span>
      <button id="minerNext" onclick="minerPage(1)">Next &rarr;</button>
    </div>
  </div>

  <div class="card">
    <div class="k">Recent Payouts (Verified Proof)</div>
    <div class="table-wrap">
      <table>
        <thead><tr><th>Address</th><th>Paid (QCR)</th><th>TxID (Verify)</th><th>Share</th></tr></thead>
        <tbody id="payoutRows"><tr><td colspan="4">No payouts recorded yet.</td></tr></tbody>
      </table>
    </div>
    <div class="pager">
      <button id="payPrev" onclick="payPage(-1)">&larr; Newer</button>
      <span id="payInfo">-</span>
      <button id="payNext" onclick="payPage(1)">Older &rarr;</button>
    </div>
  </div>

  <div class="card">
    <div class="k">Recent Blocks Found by Pool</div>
    <div class="table-wrap">
      <table>
        <thead><tr><th>Height</th><th>Finder</th><th>Reward</th><th>Shares</th></tr></thead>
        <tbody id="blockRows"><tr><td colspan="4">No pool blocks found yet.</td></tr></tbody>
      </table>
    </div>
    <div class="pager">
      <button id="blkPrev" onclick="blkPage(-1)">&larr; Newer</button>
      <span id="blkInfo">-</span>
      <button id="blkNext" onclick="blkPage(1)">Older &rarr;</button>
    </div>
  </div>
</div>

<script type="module">
import init, { mine_pool_batch } from '/pool-wasm/quantacore_wasm.js';

let wasmReady = false;
let mining = false;
let accepted = 0;
let lastHps = 0;
let owedQcr = '0.00000000';
let nonceCursor = Math.floor(Math.random() * 1e9);
const PAGE_SIZE = 10;
let payOffset = 0;
let blkOffset = 0;
let allPayouts = [];
let allBlocks = [];
let allMiners = [];
let minerOffset = 0;
let minerFilter = 'all';

function getFilteredMiners() {
  if (minerFilter === 'pending') {
    return allMiners.filter(m => Number(m.pending_qcr || 0) > 0).sort((a, b) => Number(b.pending_qcr) - Number(a.pending_qcr));
  }
  if (minerFilter === 'owed') {
    return allMiners.filter(m => Number(m.owed_qcr || 0) > 0).sort((a, b) => Number(b.owed_qcr) - Number(a.owed_qcr));
  }
  if (minerFilter === 'paid') {
    return allMiners.filter(m => Number(m.paid_qcr || 0) > 0).sort((a, b) => Number(b.paid_qcr) - Number(a.paid_qcr));
  }
  return allMiners;
}

function renderMiners() {
  for (const [id, key] of [['fltAll','all'],['fltPending','pending'],['fltOwed','owed'],['fltPaid','paid']]) {
    const b = document.getElementById(id);
    if (b) b.style.borderColor = (minerFilter === key) ? '#5ad2ff' : '#303d55';
  }
  const list = getFilteredMiners();
  const total = list.length;
  if (minerOffset >= total) minerOffset = Math.max(0, Math.floor((total - 1) / PAGE_SIZE) * PAGE_SIZE);
  const slice = list.slice(minerOffset, minerOffset + PAGE_SIZE);
  document.getElementById('minerRows').innerHTML = slice.length
    ? slice.map((m, i) => {
        const origIdx = allMiners.indexOf(m);
        return `<tr><td>${minerOffset + i + 1}</td><td><a class="txlink" href="https://quantacore.live/?addr=${encodeURIComponent(m.address)}" target="_blank" rel="noopener">${esc(m.address)}</a></td><td>${m.round_shares}</td><td>${m.total_shares}</td><td style="color:#7ce8ff">${esc(m.pending_qcr || '0.00000000')}</td><td class="warn">${esc(m.owed_qcr)}</td><td class="ok">${esc(m.paid_qcr || '0.00000000')}</td><td><button class="sec mini" onclick="shareMinerIdx(${origIdx})">&#120143; Share</button></td></tr>`;
      }).join('')
    : '<tr><td colspan="8">No miners match this filter.</td></tr>';
  document.getElementById('minerInfo').textContent = total ? `Showing ${minerOffset+1}-${Math.min(minerOffset+PAGE_SIZE, total)} of ${total}` : '0 miners';
  document.getElementById('minerPrev').disabled = minerOffset <= 0;
  document.getElementById('minerNext').disabled = minerOffset + PAGE_SIZE >= total;
}

window.setMinerFilter = function(key) {
  minerFilter = key;
  minerOffset = 0;
  renderMiners();
};

window.minerPage = function(dir) {
  const total = getFilteredMiners().length;
  minerOffset = Math.max(0, Math.min(minerOffset + dir * PAGE_SIZE, Math.max(0, total - 1)));
  renderMiners();
};

function esc(s) { return String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c])); }
function copyText(text, btn) {
  if (navigator.clipboard) {
    navigator.clipboard.writeText(text).then(() => {
      if (btn) { const old = btn.textContent; btn.textContent = 'Copied!'; setTimeout(() => btn.textContent = old, 1200); }
    });
  }
}
function openXShare(text, url) {
  window.open('https://twitter.com/intent/tweet?text=' + encodeURIComponent(text) + '&url=' + encodeURIComponent(url), '_blank', 'noopener');
}
window.shareMinerIdx = function(i) {
  const m = allMiners[i]; if (!m) return;
  const paid = Number(m.paid_qcr || 0);
  const text = paid > 0
    ? `I'm mining quantum-safe #QCR (ML-DSA-65) on QuantaCore Pool!\nPaid so far: ${paid.toLocaleString()} QCR (${m.total_shares} shares)\nZero premine • Fair CPU/mobile mining`
    : `I'm mining quantum-safe #QCR (ML-DSA-65) on QuantaCore Pool!\nTotal shares: ${m.total_shares} • Owed: ${m.owed_qcr} QCR\nZero premine • Fair CPU/mobile mining`;
  // Never embed ?addr= so new visitors always enter their own payout wallet.
  openXShare(text, 'https://pool.quantacore.live');
};
window.sharePayoutIdx = function(i, btn) {
  const p = allPayouts[payOffset + i]; if (!p) return;
  const url = `https://quantacore.live/?tx=${encodeURIComponent(p.txid)}`;
  copyText(url, btn);
};
window.shareMinerOnX = function() {
  const addr = document.getElementById('minerAddr').value.trim();
  const idx = allMiners.findIndex(m => m.address === addr);
  if (idx >= 0) { window.shareMinerIdx(idx); return; }
  openXShare(`Mining quantum-safe #QCR (ML-DSA-65) on QuantaCore Pool!\nZero premine • Fair CPU & mobile Argon2id mining`, 'https://pool.quantacore.live');
};
window.copyShareLink = function(btn) {
  copyText('https://pool.quantacore.live', btn);
};

function renderPayouts() {
  const total = allPayouts.length;
  const slice = allPayouts.slice(payOffset, payOffset + PAGE_SIZE);
  document.getElementById('payoutRows').innerHTML = slice.length
    ? slice.map((p, i) => `<tr><td><a class="txlink" href="https://quantacore.live/?addr=${encodeURIComponent(p.address)}" target="_blank" rel="noopener">${esc(p.address)}</a></td><td class="ok">${esc(p.amount_qcr)}</td><td><a class="txlink" href="https://quantacore.live/?tx=${encodeURIComponent(p.txid)}" target="_blank" rel="noopener">${esc(p.txid)}</a></td><td><button class="sec mini" onclick="sharePayoutIdx(${i}, this)">Copy Proof</button></td></tr>`).join('')
    : '<tr><td colspan="4">No payouts recorded yet.</td></tr>';
  document.getElementById('payInfo').textContent = total ? `Showing ${payOffset+1}-${Math.min(payOffset+PAGE_SIZE, total)} of ${total}` : '0 payouts';
  document.getElementById('payPrev').disabled = payOffset <= 0;
  document.getElementById('payNext').disabled = payOffset + PAGE_SIZE >= total;
}

function renderBlocks() {
  const total = allBlocks.length;
  const slice = allBlocks.slice(blkOffset, blkOffset + PAGE_SIZE);
  document.getElementById('blockRows').innerHTML = slice.length
    ? slice.map(b => `<tr><td>#${b.height}</td><td>${b.finder}</td><td class="ok">${b.reward_qcr} QCR</td><td>${b.round_shares}</td></tr>`).join('')
    : '<tr><td colspan="4">No pool blocks found yet.</td></tr>';
  document.getElementById('blkInfo').textContent = total ? `Showing ${blkOffset+1}-${Math.min(blkOffset+PAGE_SIZE, total)} of ${total}` : '0 blocks';
  document.getElementById('blkPrev').disabled = blkOffset <= 0;
  document.getElementById('blkNext').disabled = blkOffset + PAGE_SIZE >= total;
}

window.payPage = function(dir) {
  payOffset = Math.max(0, Math.min(payOffset + dir * PAGE_SIZE, Math.max(0, allPayouts.length - 1)));
  renderPayouts();
};

window.blkPage = function(dir) {
  blkOffset = Math.max(0, Math.min(blkOffset + dir * PAGE_SIZE, Math.max(0, allBlocks.length - 1)));
  renderBlocks();
};

function short(s, n=16) { return s && s.length > n ? s.slice(0, n) + '...' : s; }
function setLog(msg, cls='') {
  const el = document.getElementById('mineLog');
  el.textContent = msg;
  el.className = 'mono ' + cls;
}
function updateStats() {
  document.getElementById('mineStats').textContent =
    `${mining ? 'MINING' : 'IDLE'} | ${lastHps.toFixed(1)} H/s | Accepted: ${accepted} | Owed: ${owedQcr} QCR`;
}

async function refreshPool() {
  try {
    const d = await fetch('/api/pool/status').then(r => r.json());
    document.getElementById('pHeight').textContent = '#' + d.height;
    document.getElementById('pMiners').textContent = d.active_miners;
    document.getElementById('pRound').textContent = d.total_round_shares;
    document.getElementById('pBlocks').textContent = d.blocks_found_count;
    document.getElementById('pFee').textContent = d.fee_pct.toFixed(1) + '%';
    document.getElementById('pFactor').textContent = d.share_factor + 'x easy';
    allMiners = d.miners || [];
    renderMiners();
    allPayouts = d.recent_payouts || [];
    allBlocks = d.recent_blocks || [];
    renderPayouts();
    renderBlocks();
  } catch {}
}

window.toggleMine = async function() {
  const btn = document.getElementById('mineBtn');
  if (mining) {
    mining = false;
    btn.innerHTML = '&#9654; Start Pool Mining';
    btn.classList.remove('stop');
    updateStats();
    setLog('Stopped.');
    return;
  }
  const addr = document.getElementById('minerAddr').value.trim();
  if (!addr.startsWith('qcr1')) { setLog('Enter a valid qcr1... address first!', 'err'); return; }
  localStorage.setItem('qcr_pool_addr', addr);
  if (!wasmReady) {
    setLog('Loading Argon2id WASM engine...', 'warn');
    await init();
    wasmReady = true;
  }
  mining = true;
  btn.innerHTML = '&#9209; Stop Mining';
  btn.classList.add('stop');
  mineLoop(addr);
};

async function mineLoop(addr) {
  while (mining) {
    try {
      const job = await fetch('/api/pool/work').then(r => r.json());
      const t0 = performance.now();
      const batch = 2; // Keep phone browser UI smooth & responsive
      const res = JSON.parse(mine_pool_batch(
        job.header_hex,
        job.network_id,
        job.share_bits,
        job.argon2_mem_kib,
        job.argon2_time_cost,
        BigInt(nonceCursor),
        batch
      ));
      const dt = Math.max((performance.now() - t0) / 1000, 0.05);
      lastHps = res.hashes / dt;
      nonceCursor += batch;
      if (res.found) {
        setLog('Valid share found! Submitting nonce ' + res.nonce + '...', 'ok');
        const sub = await fetch('/api/pool/submit', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ job_id: job.job_id, nonce: Number(res.nonce), address: addr })
        });
        const out = await sub.json();
        if (sub.ok && out.accepted) {
          accepted += 1;
          owedQcr = out.my_owed_qcr;
          setLog(out.is_block ? `BLOCK #${out.block_height} FOUND! Owed: ${owedQcr} QCR` : `Share accepted! Total owed: ${owedQcr} QCR`, 'ok');
          refreshPool();
        } else {
          setLog('Share rejected: ' + (out.error || 'stale'), 'warn');
        }
      } else {
        setLog(`Mining job #${job.job_id} (height #${job.height})...`);
      }
      updateStats();
      await new Promise(r => setTimeout(r, 20)); // Yield to UI thread
    } catch (e) {
      setLog('Pool error: ' + e.message, 'err');
      await new Promise(r => setTimeout(r, 2000));
    }
  }
}

const savedAddr = localStorage.getItem('qcr_pool_addr');
if (savedAddr) document.getElementById('minerAddr').value = savedAddr;
refreshPool();
setInterval(refreshPool, 5000);
</script>
</body>
</html>"##.to_string()
}

#[derive(Debug, Clone, Deserialize)]
struct PoolWorkResp {
    job_id: u64,
    height: u64,
    network_id: u8,
    header_hex: String,
    share_bits: u32,
}

fn http_get_json(url: &str) -> Result<String, String> {
    let out = std::process::Command::new("curl")
        .args(["-sS", "--max-time", "10", "-f", url])
        .output()
        .map_err(|e| format!("failed to run curl: {e}"))?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
    }
    String::from_utf8(out.stdout).map_err(|e| format!("invalid UTF-8: {e}"))
}

fn http_post_json(url: &str, body: &str) -> Result<(u16, String), String> {
    let out = std::process::Command::new("curl")
        .args([
            "-sS",
            "--max-time",
            "15",
            "-X",
            "POST",
            "-H",
            "Content-Type: application/json",
            "-d",
            body,
            "-w",
            "\n%{http_code}",
            url,
        ])
        .output()
        .map_err(|e| format!("failed to run curl: {e}"))?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
    }
    let text = String::from_utf8(out.stdout).map_err(|e| format!("invalid UTF-8: {e}"))?;
    if let Some((resp_body, code_str)) = text.rsplit_once('\n') {
        let code = code_str.trim().parse::<u16>().unwrap_or(500);
        Ok((code, resp_body.to_string()))
    } else {
        Ok((200, text))
    }
}

/// Runs a headless, multi-threaded CLI pool miner (`quantacore pool-mine`).
/// Auto-reconnects on network errors and switches jobs immediately when a new block arrives.
pub fn run_pool_miner(
    pool_url: &str,
    address: &str,
    threads: Option<usize>,
) -> std::io::Result<()> {
    use rand_core::{OsRng, RngCore};
    use std::sync::atomic::{AtomicU64, Ordering};

    let addr = Address::decode(address.trim()).map_err(|e| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("invalid qcr1 address: {e}"),
        )
    })?;
    let addr_str = addr.encode();
    let base = pool_url.trim().trim_end_matches('/').to_string();
    let work_url = format!("{base}/api/pool/work");
    let submit_url = format!("{base}/api/pool/submit");

    let default_threads = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(2)
        / 2;
    let workers = threads.unwrap_or(default_threads.max(1)).max(1);

    println!("=== QuantaCore ({COIN_TICKER}) Headless CLI Pool Miner ===");
    println!("Pool URL : {base}");
    println!("Address  : {addr_str}");
    println!("Threads  : {workers}");
    println!("Status   : Connecting (press Ctrl+C to stop)...");

    let current_job: Arc<Mutex<Option<(PoolWorkResp, Vec<u8>, Network)>>> =
        Arc::new(Mutex::new(None));
    let hashes = Arc::new(AtomicU64::new(0));
    let accepted = Arc::new(AtomicU64::new(0));
    let blocks = Arc::new(AtomicU64::new(0));
    let last_owed = Arc::new(Mutex::new("0.00000000".to_string()));

    // Job poller thread (auto-reconnects & refreshes every 2s).
    {
        let job_ref = Arc::clone(&current_job);
        let poll_url = work_url.clone();
        std::thread::spawn(move || {
            let mut last_warn = std::time::Instant::now() - Duration::from_secs(60);
            loop {
                match http_get_json(&poll_url) {
                    Ok(body) => match serde_json::from_str::<PoolWorkResp>(&body) {
                        Ok(w) => {
                            if let Ok(hdr) = hex::decode(&w.header_hex) {
                                if hdr.len() == 96 {
                                    let net = if w.network_id == Network::Mainnet.id_byte() {
                                        Network::Mainnet
                                    } else {
                                        Network::Devnet
                                    };
                                    let mut guard = job_ref.lock().unwrap();
                                    let changed = guard
                                        .as_ref()
                                        .map(|(old, _, _)| old.job_id != w.job_id)
                                        .unwrap_or(true);
                                    if changed {
                                        *guard = Some((w, hdr, net));
                                    }
                                }
                            }
                        }
                        Err(e) if last_warn.elapsed() > Duration::from_secs(15) => {
                            eprintln!("Pool work parse error: {e}");
                            last_warn = std::time::Instant::now();
                        }
                        _ => {}
                    },
                    Err(e) if last_warn.elapsed() > Duration::from_secs(15) => {
                        eprintln!("Pool unreachable ({e}); retrying...");
                        last_warn = std::time::Instant::now();
                    }
                    _ => {}
                }
                std::thread::sleep(Duration::from_secs(2));
            }
        });
    }

    // Worker threads
    for tid in 0..workers {
        let job_ref = Arc::clone(&current_job);
        let hashes_ref = Arc::clone(&hashes);
        let acc_ref = Arc::clone(&accepted);
        let blk_ref = Arc::clone(&blocks);
        let owed_ref = Arc::clone(&last_owed);
        let sub_url = submit_url.clone();
        let addr_copy = addr_str.clone();
        let mut nonce = OsRng.next_u64() ^ ((tid as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15));

        std::thread::spawn(move || loop {
            let snap = { job_ref.lock().unwrap().clone() };
            let Some((job, mut hdr, net)) = snap else {
                std::thread::sleep(Duration::from_millis(250));
                continue;
            };
            hdr[88..96].copy_from_slice(&nonce.to_le_bytes());
            let h = pow_hash(&hdr, net);
            hashes_ref.fetch_add(1, Ordering::Relaxed);

            if hash_meets_target(&h, job.share_bits) {
                let payload = serde_json::json!({
                    "job_id": job.job_id,
                    "nonce": nonce,
                    "address": addr_copy
                })
                .to_string();
                match http_post_json(&sub_url, &payload) {
                    Ok((200, body)) => {
                        if let Ok(v) = serde_json::from_str::<serde_json::Value>(&body) {
                            if v["accepted"].as_bool().unwrap_or(false) {
                                acc_ref.fetch_add(1, Ordering::Relaxed);
                                if let Some(o) = v["my_owed_qcr"].as_str() {
                                    *owed_ref.lock().unwrap() = o.to_string();
                                }
                                if v["is_block"].as_bool().unwrap_or(false) {
                                    blk_ref.fetch_add(1, Ordering::Relaxed);
                                    println!(
                                        "*** BLOCK #{} FOUND! Owed: {} QCR ***",
                                        v["block_height"].as_u64().unwrap_or(job.height),
                                        v["my_owed_qcr"].as_str().unwrap_or("?")
                                    );
                                }
                            }
                        }
                    }
                    Ok((code, body)) => {
                        eprintln!("Share rejected (HTTP {code}): {body}");
                    }
                    Err(e) => {
                        eprintln!("Share submit error: {e}");
                    }
                }
            }
            nonce = nonce.wrapping_add(1);
        });
    }

    // Main stats reporter loop (every 5s)
    let mut prev_hashes = 0u64;
    let mut prev_t = std::time::Instant::now();
    loop {
        std::thread::sleep(Duration::from_secs(5));
        let dt = prev_t.elapsed().as_secs_f64().max(0.1);
        let cur = hashes.load(Ordering::Relaxed);
        let hps = cur.saturating_sub(prev_hashes) as f64 / dt;
        prev_hashes = cur;
        prev_t = std::time::Instant::now();

        let h = current_job
            .lock()
            .unwrap()
            .as_ref()
            .map(|(j, _, _)| j.height)
            .unwrap_or(0);
        let owed = last_owed.lock().unwrap().clone();
        println!(
            "[Pool] Height #{h} | {hps:.2} H/s | Accepted: {} | Blocks: {} | Owed: {owed} QCR",
            accepted.load(Ordering::Relaxed),
            blocks.load(Ordering::Relaxed)
        );
    }
}

#[cfg(test)]
mod tests {
    use super::easier_bits;
    use crate::params::Network;
    use crate::pow::bits_to_target;

    #[test]
    fn easier_bits_scales_up_and_clamps_to_pow_limit() {
        let base = 0x1f1a_2f3c;
        let easy = easier_bits(base, 16, Network::Mainnet);
        assert!(bits_to_target(easy) >= bits_to_target(base));

        let capped = easier_bits(Network::Mainnet.pow_limit_bits(), 64, Network::Mainnet);
        assert_eq!(capped, Network::Mainnet.pow_limit_bits());
    }

    #[test]
    fn mark_paid_validates_token_and_deducts_owed() {
        let mut st = super::PoolState::default();
        let addr = "qcr1q87qgzazf90wnsdg248l6j5mn53mg9zcuu5t2hdj";
        st.owed_quanta.insert(addr.to_string(), 500 * 100_000_000);

        // Disabled without token
        let good_tx = "a".repeat(64);
        let (code, _) = super::apply_mark_paid(&mut st, None, "secret", addr, "100", &good_tx);
        assert_eq!(code, 403);
        // Wrong token rejected
        let (code, _) = super::apply_mark_paid(&mut st, Some("secret"), "wrong", addr, "100", &good_tx);
        assert_eq!(code, 403);
        // Invalid (non-64-hex) txid rejected
        let (code, _) = super::apply_mark_paid(&mut st, Some("secret"), "secret", addr, "100", addr);
        assert_eq!(code, 400);
        // Over-payout rejected
        let (code, _) = super::apply_mark_paid(&mut st, Some("secret"), "secret", addr, "600", &good_tx);
        assert_eq!(code, 400);
        // Valid partial payout deducts owed and records history
        let (code, _) = super::apply_mark_paid(&mut st, Some("secret"), "secret", addr, "200", &good_tx);
        assert_eq!(code, 200);
        assert_eq!(st.owed_quanta[addr], 300 * 100_000_000);
        assert_eq!(st.paid_quanta[addr], 200 * 100_000_000);
        assert_eq!(st.payout_history.len(), 1);
    }
}
