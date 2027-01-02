//! QuantaCore (`QCR`) P2P node server, peer discovery, fork choice, and gossip relay.
//!
//! Every connection uses the hybrid `X25519 + ML-KEM-768` encrypted channel
//! from [`crate::p2p_crypto`].

use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{IpAddr, TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use thiserror::Error;

use crate::block::Block;
use crate::chain::{Blockchain, ChainError};
use crate::crypto::Hash32;
use crate::p2p_crypto::{SecureChannel, TransportError};
use crate::params::Network;
use crate::tx::Transaction;

const MAX_SYNC_BATCH: u32 = 32;
const MAX_PEERS: usize = 64;
const MAX_SEEN_CACHE: usize = 2048;
const IO_TIMEOUT: Duration = Duration::from_secs(15);
const PEERS_FILE: &str = "peers.json";

/// Peer-abuse defense constants.
const BAN_THRESHOLD: u32 = 100;
const BAN_DURATION: Duration = Duration::from_secs(600); // 10 minutes
const RATE_WINDOW: Duration = Duration::from_secs(10);
const MAX_CONNS_PER_WINDOW: usize = 20;
const PENALTY_BAD_HANDSHAKE: u32 = 50;
const PENALTY_INVALID_BLOCK: u32 = 25;
const PENALTY_INVALID_TX: u32 = 15;

#[derive(Debug, Error)]
pub enum P2pError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("transport error: {0}")]
    Transport(#[from] TransportError),
    #[error("chain error: {0}")]
    Chain(#[from] ChainError),
    #[error("unexpected response from peer")]
    UnexpectedResponse,
    #[error("peer rejected request: {0}")]
    Rejected(String),
    #[error("incomplete sync from peer (expected height {expected}, reached {got})")]
    IncompleteSync { expected: u64, got: u64 },
}

/// Summary status returned by a peer.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerStatus {
    pub network: Network,
    pub genesis_hash: Hash32,
    pub height: u64,
    pub tip_hash: Hash32,
    /// Decimal string of cumulative `u128` Proof-of-Work (lossless in JSON).
    pub total_work: String,
    pub total_issued: u64,
    pub mempool_len: usize,
    pub peer_count: usize,
}

/// Encrypted P2P wire protocol messages.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum WireMessage {
    Ping { nonce: u64 },
    Pong { nonce: u64 },
    Announce { listen_addr: String },
    GetPeers,
    Peers { addrs: Vec<String> },
    GetStatus,
    Status(PeerStatus),
    GetBlocks { start_height: u64, max_count: u32 },
    Blocks { blocks: Vec<Block> },
    NewBlock { block: Block },
    NewTx { tx: Transaction },
    Ack { accepted: bool, reason: String },
    GetMempool,
    Mempool { txs: Vec<Transaction> },
}

/// Bounded FIFO deduplication cache for loop-free gossip relay.
pub struct SeenCache {
    set: HashSet<Hash32>,
    order: VecDeque<Hash32>,
    cap: usize,
}

impl SeenCache {
    pub fn new(cap: usize) -> Self {
        Self {
            set: HashSet::new(),
            order: VecDeque::new(),
            cap,
        }
    }

    /// Returns `true` if `id` is already in the seen cache.
    pub fn contains(&self, id: &Hash32) -> bool {
        self.set.contains(id)
    }

    /// Inserts `id` and returns `true` if it was **not** already seen.
    pub fn mark_new(&mut self, id: Hash32) -> bool {
        if !self.set.insert(id) {
            return false;
        }
        self.order.push_back(id);
        while self.order.len() > self.cap {
            if let Some(old) = self.order.pop_front() {
                self.set.remove(&old);
            }
        }
        true
    }
}

/// Per-IP misbehavior scoring, temporary banning, and connection rate limiting.
pub struct PeerDefense {
    scores: HashMap<IpAddr, u32>,
    banned_until: HashMap<IpAddr, Instant>,
    conn_times: HashMap<IpAddr, VecDeque<Instant>>,
}

impl Default for PeerDefense {
    fn default() -> Self {
        Self::new()
    }
}

impl PeerDefense {
    pub fn new() -> Self {
        Self {
            scores: HashMap::new(),
            banned_until: HashMap::new(),
            conn_times: HashMap::new(),
        }
    }

    /// Returns `true` if `ip` is currently banned.
    pub fn is_banned(&mut self, ip: IpAddr) -> bool {
        if let Some(&until) = self.banned_until.get(&ip) {
            if Instant::now() < until {
                return true;
            }
            self.banned_until.remove(&ip);
            self.scores.remove(&ip);
        }
        false
    }

    /// Records a new incoming connection from `ip` and returns `false` if rate-limited.
    pub fn check_rate_limit(&mut self, ip: IpAddr) -> bool {
        let now = Instant::now();
        let queue = self.conn_times.entry(ip).or_default();
        while let Some(&front) = queue.front() {
            if now.duration_since(front) > RATE_WINDOW {
                queue.pop_front();
            } else {
                break;
            }
        }
        if queue.len() >= MAX_CONNS_PER_WINDOW {
            return false;
        }
        queue.push_back(now);
        true
    }

    /// Adds penalty points to `ip`; returns `true` if this violation triggered a ban.
    pub fn record_violation(&mut self, ip: IpAddr, points: u32) -> bool {
        let score = self.scores.entry(ip).or_insert(0);
        *score = score.saturating_add(points);
        if *score >= BAN_THRESHOLD {
            self.banned_until.insert(ip, Instant::now() + BAN_DURATION);
            return true;
        }
        false
    }

    /// Number of currently active bans.
    pub fn active_ban_count(&mut self) -> usize {
        let now = Instant::now();
        self.banned_until.retain(|_, &mut until| now < until);
        self.banned_until.len()
    }
}

/// Shared node runtime state (blockchain + peer registry + gossip dedup + defense).
pub struct NodeState {
    pub chain: Blockchain,
    pub self_addr: String,
    pub peers: Vec<String>,
    pub seen_blocks: SeenCache,
    pub seen_txs: SeenCache,
    pub defense: PeerDefense,
}

impl NodeState {
    pub fn new(chain: Blockchain, self_addr: String, initial_peers: &[String]) -> Self {
        let saved = load_peers(&chain.data_dir);
        let mut state = Self {
            chain,
            self_addr,
            peers: Vec::new(),
            seen_blocks: SeenCache::new(MAX_SEEN_CACHE),
            seen_txs: SeenCache::new(MAX_SEEN_CACHE),
            defense: PeerDefense::new(),
        };
        for p in initial_peers {
            state.add_peer_initial(p);
        }
        for p in &saved {
            state.add_peer_memory_only(p);
        }
        state
    }

    fn add_peer_initial(&mut self, addr: &str) -> bool {
        let trimmed = addr.trim();
        let Ok(sock_addr) = trimmed.parse::<std::net::SocketAddr>() else {
            return false;
        };
        if sock_addr.port() == 0
            || sock_addr.ip().is_unspecified()
            || trimmed == self.self_addr
            || self.peers.len() >= MAX_PEERS
            || self.peers.iter().any(|p| p == trimmed)
        {
            return false;
        }
        self.peers.push(trimmed.to_string());
        true
    }

    fn add_peer_memory_only(&mut self, addr: &str) -> bool {
        let trimmed = addr.trim();
        // Reject malformed, wildcard, loopback, private, link-local, and CGNAT addresses
        // to prevent peer-table pollution.
        let Ok(sock_addr) = trimmed.parse::<std::net::SocketAddr>() else {
            return false;
        };
        if !is_public_peer_addr(trimmed)
            || trimmed == self.self_addr
            || self.peers.len() >= MAX_PEERS
            || self.peers.iter().any(|p| p == trimmed)
        {
            return false;
        }
        // Cap peers per IP (max 2) so one host cannot fill the peer table with different ports.
        let target_ip = sock_addr.ip();
        let same_ip_count = self
            .peers
            .iter()
            .filter_map(|p| p.parse::<std::net::SocketAddr>().ok())
            .filter(|sa| sa.ip() == target_ip)
            .count();
        if same_ip_count >= 2 {
            return false;
        }
        self.peers.push(trimmed.to_string());
        true
    }

    /// Adds a peer address if valid, non-self, unique, and within `MAX_PEERS`,
    /// persisting the updated peer table to `peers.json`.
    pub fn add_peer(&mut self, addr: &str) -> bool {
        if self.add_peer_memory_only(addr) {
            let _ = save_peers(&self.chain.data_dir, &self.peers);
            true
        } else {
            false
        }
    }
}

fn is_public_ipv4(ip: std::net::Ipv4Addr) -> bool {
    let o = ip.octets();
    let is_cgnat = o[0] == 100 && (64..=127).contains(&o[1]);
    !ip.is_unspecified()
        && !ip.is_loopback()
        && !ip.is_private()
        && !ip.is_link_local()
        && !ip.is_multicast()
        && !ip.is_broadcast()
        && !is_cgnat
}

/// Returns `true` only if `addr` parses as a routable public `ip:port` socket address
/// (rejecting unspecified, loopback, RFC1918 private, link-local, multicast, CGNAT,
/// IPv6 unique-local `fc00::/7`, IPv6 link-local `fe80::/10`, and private IPv4-mapped IPv6).
pub fn is_public_peer_addr(addr: &str) -> bool {
    let Ok(sock) = addr.trim().parse::<std::net::SocketAddr>() else {
        return false;
    };
    if sock.port() == 0 {
        return false;
    }
    match sock.ip() {
        IpAddr::V4(ip) => is_public_ipv4(ip),
        IpAddr::V6(ip) => {
            if let Some(v4) = ip.to_ipv4_mapped() {
                return is_public_ipv4(v4);
            }
            let seg0 = ip.segments()[0];
            let is_unique_local = (seg0 & 0xfe00) == 0xfc00; // fc00::/7
            let is_link_local = (seg0 & 0xffc0) == 0xfe80; // fe80::/10
            !ip.is_unspecified()
                && !ip.is_loopback()
                && !ip.is_multicast()
                && !is_unique_local
                && !is_link_local
        }
    }
}

/// Loads persisted peer addresses from `<data_dir>/peers.json`.
pub fn load_peers(data_dir: &std::path::Path) -> Vec<String> {
    let path = data_dir.join(PEERS_FILE);
    let Ok(raw) = std::fs::read_to_string(path) else {
        return Vec::new();
    };
    serde_json::from_str::<Vec<String>>(&raw)
        .unwrap_or_default()
        .into_iter()
        .take(MAX_PEERS)
        .collect()
}

/// Atomically persists discovered peer addresses to `<data_dir>/peers.json`.
pub fn save_peers(data_dir: &std::path::Path, peers: &[String]) -> std::io::Result<()> {
    std::fs::create_dir_all(data_dir)?;
    let path = data_dir.join(PEERS_FILE);
    let tmp = data_dir.join("peers.json.tmp");
    let json = serde_json::to_string_pretty(peers)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    std::fs::write(&tmp, json)?;
    std::fs::rename(&tmp, &path)?;
    Ok(())
}

fn connect_secure(addr: &str, network: Network) -> Result<SecureChannel, P2pError> {
    let stream = TcpStream::connect(addr)?;
    let _ = stream.set_read_timeout(Some(IO_TIMEOUT));
    let _ = stream.set_write_timeout(Some(IO_TIMEOUT));
    Ok(SecureChannel::client_handshake(stream, network)?)
}

/// Queries a peer's current height, tip hash, cumulative work, and peer count.
pub fn fetch_peer_status(addr: &str, network: Network) -> Result<PeerStatus, P2pError> {
    let mut ch = connect_secure(addr, network)?;
    ch.send_msg(&WireMessage::GetStatus)?;
    match ch.recv_msg::<WireMessage>()? {
        WireMessage::Status(status) => Ok(status),
        _ => Err(P2pError::UnexpectedResponse),
    }
}

/// Queries a peer's discovered peer address list over `X25519 + ML-KEM-768`.
pub fn fetch_peer_list(addr: &str, network: Network) -> Result<Vec<String>, P2pError> {
    let mut ch = connect_secure(addr, network)?;
    ch.send_msg(&WireMessage::GetPeers)?;
    match ch.recv_msg::<WireMessage>()? {
        WireMessage::Peers { addrs } => Ok(addrs),
        _ => Err(P2pError::UnexpectedResponse),
    }
}

/// Fetches pending mempool transactions from `addr` and inserts valid new ones into `chain.mempool`.
pub fn sync_mempool_from_peer(chain: &mut Blockchain, addr: &str) -> Result<usize, P2pError> {
    let mut ch = connect_secure(addr, chain.network)?;
    ch.send_msg(&WireMessage::GetMempool)?;
    let txs = match ch.recv_msg::<WireMessage>()? {
        WireMessage::Mempool { txs } => txs,
        _ => return Ok(0), // Backwards-compatible if peer runs an older version
    };
    let mut added = 0usize;
    for tx in txs {
        if chain.add_to_mempool(tx).is_ok() {
            added += 1;
        }
    }
    Ok(added)
}

/// Downloads blocks from a peer and applies **most-cumulative-work** fork choice.
///
/// If the peer is simply ahead on the same chain, appends missing blocks directly.
/// If the peer is on a different valid fork with strictly greater cumulative work,
/// performs a full atomic reorganization (`try_reorg`).
///
/// Returns `(blocks_synced_or_reorged, did_reorg)`.
pub fn sync_from_peer(chain: &mut Blockchain, addr: &str) -> Result<(u64, bool), P2pError> {
    sync_from_peer_with_progress(chain, addr, |_, _| {})
}

/// Same as [`sync_from_peer`] but invokes `on_progress(current_height, target_height)`
/// as blocks are downloaded and imported so GUIs can render live progress bars.
pub fn sync_from_peer_with_progress<F>(
    chain: &mut Blockchain,
    addr: &str,
    mut on_progress: F,
) -> Result<(u64, bool), P2pError>
where
    F: FnMut(u64, u64),
{
    let mut ch = connect_secure(addr, chain.network)?;
    ch.send_msg(&WireMessage::GetStatus)?;
    let peer_status = match ch.recv_msg::<WireMessage>()? {
        WireMessage::Status(s) => s,
        _ => return Err(P2pError::UnexpectedResponse),
    };

    if peer_status.network != chain.network {
        return Err(P2pError::Rejected(format!(
            "network mismatch: local={}, peer={}",
            chain.network, peer_status.network
        )));
    }
    let local_genesis = chain.blocks[0].hash();
    if peer_status.genesis_hash != local_genesis {
        return Err(P2pError::Rejected(format!(
            "genesis hash mismatch: local={}, peer={}",
            hex::encode(local_genesis),
            hex::encode(peer_status.genesis_hash)
        )));
    }

    let peer_work: u128 = peer_status.total_work.parse().map_err(|_| {
        P2pError::Rejected(format!(
            "invalid peer total_work value: '{}'",
            peer_status.total_work
        ))
    })?;
    let local_work = chain.total_work();
    if peer_work <= local_work && peer_status.height <= chain.height() {
        return Ok((0, false));
    }

    // Fast path: peer is extending our exact current tip.
    let mut synced = 0u64;
    let mut fork_detected = false;
    while chain.height() < peer_status.height {
        let start_height = chain.height() + 1;
        ch.send_msg(&WireMessage::GetBlocks {
            start_height,
            max_count: MAX_SYNC_BATCH,
        })?;
        let batch = match ch.recv_msg::<WireMessage>()? {
            WireMessage::Blocks { blocks } => blocks,
            _ => return Err(P2pError::UnexpectedResponse),
        };
        if batch.is_empty() {
            return Err(P2pError::IncompleteSync {
                expected: peer_status.height,
                got: chain.height(),
            });
        }
        for block in batch {
            match chain.add_block(block) {
                Ok(()) => {
                    synced += 1;
                    if synced % 10 == 0 || chain.height() == peer_status.height {
                        on_progress(chain.height(), peer_status.height);
                    }
                }
                Err(ChainError::BadPrevHash) => {
                    fork_detected = true;
                    break;
                }
                Err(e) => return Err(e.into()),
            }
        }
        if fork_detected {
            break;
        }
    }

    if !fork_detected && chain.height() < peer_status.height {
        return Err(P2pError::IncompleteSync {
            expected: peer_status.height,
            got: chain.height(),
        });
    }

    if !fork_detected
        && (peer_work <= chain.total_work() || peer_status.tip_hash == chain.tip().hash())
    {
        return Ok((synced, false));
    }

    // Fork path: download full candidate chain and apply most-cumulative-work rule.
    if peer_work <= chain.total_work() {
        return Ok((synced, false));
    }
    let mut candidate: Vec<Block> = Vec::with_capacity((peer_status.height + 1) as usize);
    let mut next_h = 0u64;
    while next_h <= peer_status.height {
        ch.send_msg(&WireMessage::GetBlocks {
            start_height: next_h,
            max_count: MAX_SYNC_BATCH,
        })?;
        let batch = match ch.recv_msg::<WireMessage>()? {
            WireMessage::Blocks { blocks } => blocks,
            _ => return Err(P2pError::UnexpectedResponse),
        };
        if batch.is_empty() {
            return Err(P2pError::IncompleteSync {
                expected: peer_status.height,
                got: candidate.len().saturating_sub(1) as u64,
            });
        }
        next_h += batch.len() as u64;
        candidate.extend(batch);
        on_progress(next_h.min(peer_status.height), peer_status.height);
    }

    let candidate_len = candidate.len() as u64;
    let reorged = chain.try_reorg(candidate)?;
    Ok((if reorged { candidate_len } else { synced }, reorged))
}

/// Pre-mining safety check for `mainnet`: connects to `addr`, verifies matching
/// `network` and `genesis_hash`, and syncs/validates any missing blocks or heavier fork.
///
/// Returns `(peer_status, blocks_synced, did_reorg)`.
pub fn verify_peer_and_sync(
    chain: &mut Blockchain,
    addr: &str,
) -> Result<(PeerStatus, u64, bool), P2pError> {
    let status = fetch_peer_status(addr, chain.network)?;
    if status.network != chain.network {
        return Err(P2pError::Rejected(format!(
            "network mismatch: local={}, peer={}",
            chain.network, status.network
        )));
    }
    let local_genesis = chain.blocks[0].hash();
    if status.genesis_hash != local_genesis {
        return Err(P2pError::Rejected(format!(
            "genesis hash mismatch: local={}, peer={}",
            hex::encode(local_genesis),
            hex::encode(status.genesis_hash)
        )));
    }
    let (synced, reorged) = sync_from_peer(chain, addr)?;
    Ok((status, synced, reorged))
}

/// Checks **all** peers in `peers` for fallback resilience and picks the first reachable
/// peer that passes `network`, `genesis_hash`, and complete-sync verification.
///
/// If a peer returns a `network` or `genesis_hash` mismatch, rejects immediately so miners
/// never silently ignore a wrong-network configuration.
///
/// Returns `(active_peer_addr, peer_status, blocks_synced, did_reorg)`.
pub fn verify_any_peer_and_sync(
    chain: &mut Blockchain,
    peers: &[String],
) -> Result<(String, PeerStatus, u64, bool), P2pError> {
    if peers.is_empty() {
        return Err(P2pError::Rejected("no peers configured".to_string()));
    }
    let mut last_err: Option<P2pError> = None;
    let mut best_status: Option<(String, PeerStatus)> = None;
    let mut total_synced = 0u64;
    let mut any_reorg = false;

    for addr in peers {
        match verify_peer_and_sync(chain, addr) {
            Ok((st, synced, reorged)) => {
                total_synced = total_synced.saturating_add(synced);
                any_reorg |= reorged;
                best_status = Some((addr.clone(), st));
            }
            Err(P2pError::Rejected(msg)) => {
                return Err(P2pError::Rejected(msg));
            }
            Err(e) => {
                last_err = Some(e);
            }
        }
    }

    match best_status {
        Some((active, st)) => Ok((active, st, total_synced, any_reorg)),
        None => Err(last_err.unwrap_or_else(|| P2pError::Rejected("all peers unreachable".to_string()))),
    }
}

/// Broadcasts a newly mined block to a list of peers (best-effort per peer).
pub fn broadcast_block(
    peers: &[String],
    network: Network,
    block: &Block,
) -> Vec<(String, Result<(), String>)> {
    let mut results = Vec::new();
    for addr in peers {
        let outcome = (|| -> Result<(), P2pError> {
            let mut ch = connect_secure(addr, network)?;
            ch.send_msg(&WireMessage::NewBlock {
                block: block.clone(),
            })?;
            match ch.recv_msg::<WireMessage>()? {
                WireMessage::Ack { accepted: true, .. } => Ok(()),
                WireMessage::Ack {
                    accepted: false,
                    reason,
                } => Err(P2pError::Rejected(reason)),
                _ => Err(P2pError::UnexpectedResponse),
            }
        })();
        results.push((addr.clone(), outcome.map_err(|e| e.to_string())));
    }
    results
}

/// Broadcasts a signed transaction to a list of peers (best-effort per peer).
pub fn broadcast_tx(
    peers: &[String],
    network: Network,
    tx: &Transaction,
) -> Vec<(String, Result<(), String>)> {
    let mut results = Vec::new();
    for addr in peers {
        let outcome = (|| -> Result<(), P2pError> {
            let mut ch = connect_secure(addr, network)?;
            ch.send_msg(&WireMessage::NewTx { tx: tx.clone() })?;
            match ch.recv_msg::<WireMessage>()? {
                WireMessage::Ack { accepted: true, .. } => Ok(()),
                WireMessage::Ack {
                    accepted: false,
                    reason,
                } => Err(P2pError::Rejected(reason)),
                _ => Err(P2pError::UnexpectedResponse),
            }
        })();
        results.push((addr.clone(), outcome.map_err(|e| e.to_string())));
    }
    results
}

fn spawn_gossip_block(peers: Vec<String>, network: Network, block: Block) {
    if peers.is_empty() {
        return;
    }
    std::thread::spawn(move || {
        let _ = broadcast_block(&peers, network, &block);
    });
}

fn spawn_gossip_tx(peers: Vec<String>, network: Network, tx: Transaction) {
    if peers.is_empty() {
        return;
    }
    std::thread::spawn(move || {
        let _ = broadcast_tx(&peers, network, &tx);
    });
}

/// Handles a single incoming hybrid-encrypted peer connection until disconnect.
pub fn handle_peer_connection(
    stream: TcpStream,
    network: Network,
    shared: Arc<Mutex<NodeState>>,
) -> Result<(), P2pError> {
    let peer_ip = stream.peer_addr().ok().map(|a| a.ip());
    let _ = stream.set_read_timeout(Some(IO_TIMEOUT));
    let _ = stream.set_write_timeout(Some(IO_TIMEOUT));
    let mut ch = match SecureChannel::server_handshake(stream, network) {
        Ok(c) => c,
        Err(e) => {
            // Do not penalize clean immediate disconnects from port/health probes.
            let is_probe = matches!(
                &e,
                TransportError::Io(io_err)
                    if io_err.kind() == std::io::ErrorKind::UnexpectedEof
                        || io_err.kind() == std::io::ErrorKind::ConnectionReset
            );
            if !is_probe {
                if let Some(ip) = peer_ip {
                    let mut guard = shared.lock().expect("node state poisoned");
                    if guard.defense.record_violation(ip, PENALTY_BAD_HANDSHAKE) {
                        eprintln!("Banned {ip} after repeated failed handshakes");
                    }
                }
            }
            return Err(e.into());
        }
    };

    let mut announced_this_conn = 0u32;
    loop {
        let msg: WireMessage = match ch.recv_msg() {
            Ok(m) => m,
            Err(TransportError::Io(e))
                if e.kind() == std::io::ErrorKind::UnexpectedEof
                    || e.kind() == std::io::ErrorKind::ConnectionReset =>
            {
                return Ok(());
            }
            Err(e) => return Err(e.into()),
        };

        let reply = match msg {
            WireMessage::Ping { nonce } => WireMessage::Pong { nonce },
            WireMessage::Announce { listen_addr } => {
                if announced_this_conn >= 2 {
                    WireMessage::Ack {
                        accepted: false,
                        reason: "max 2 peer announcements per connection".to_string(),
                    }
                } else {
                    announced_this_conn += 1;
                    let candidate = listen_addr.trim().to_string();
                    // Only probe the announced port if its IP matches the connecting peer's own IP,
                    // preventing outbound SSRF / connection-bounce abuse.
                    let reachable = is_public_peer_addr(&candidate)
                        && candidate
                            .parse::<std::net::SocketAddr>()
                            .ok()
                            .map(|sa| {
                                peer_ip.map(|pip| pip == sa.ip()).unwrap_or(false)
                                    && TcpStream::connect_timeout(&sa, Duration::from_secs(2))
                                        .is_ok()
                            })
                            .unwrap_or(false);
                    let mut guard = shared.lock().expect("node state poisoned");
                    let added = if reachable {
                        guard.add_peer(&candidate)
                    } else {
                        false
                    };
                    if added {
                        println!(
                            "P2P discovered reachable peer {candidate} (total peers={})",
                            guard.peers.len()
                        );
                    }
                    WireMessage::Ack {
                        accepted: added,
                        reason: if added {
                            format!("registered peer {candidate}")
                        } else {
                            "peer unreachable, non-public, already known, or ignored".to_string()
                        },
                    }
                }
            }
            WireMessage::GetPeers => {
                let guard = shared.lock().expect("node state poisoned");
                WireMessage::Peers {
                    addrs: guard.peers.clone(),
                }
            }
            WireMessage::GetStatus => {
                let guard = shared.lock().expect("node state poisoned");
                WireMessage::Status(PeerStatus {
                    network: guard.chain.network,
                    genesis_hash: guard.chain.blocks[0].hash(),
                    height: guard.chain.height(),
                    tip_hash: guard.chain.tip().hash(),
                    total_work: guard.chain.total_work().to_string(),
                    total_issued: guard.chain.total_issued,
                    mempool_len: guard.chain.mempool.len(),
                    peer_count: guard.peers.len(),
                })
            }
            WireMessage::GetBlocks {
                start_height,
                max_count,
            } => {
                let guard = shared.lock().expect("node state poisoned");
                let count = max_count.min(MAX_SYNC_BATCH) as usize;
                let start = start_height as usize;
                let mut blocks = Vec::new();
                if start < guard.chain.blocks.len() {
                    let end = (start + count).min(guard.chain.blocks.len());
                    let mut approx_bytes = 0usize;
                    // Keep each P2P batch comfortably under MAX_FRAME_BYTES even with JSON overhead,
                    // while always sending at least 1 block so large payout blocks never stall sync.
                    for blk in &guard.chain.blocks[start..end] {
                        let blk_bytes: usize = blk.transactions.iter().map(|t| t.serialized_size()).sum();
                        if !blocks.is_empty() && approx_bytes.saturating_add(blk_bytes) > 2 * 1024 * 1024 {
                            break;
                        }
                        approx_bytes = approx_bytes.saturating_add(blk_bytes);
                        blocks.push(blk.clone());
                    }
                }
                WireMessage::Blocks { blocks }
            }
            WireMessage::NewBlock { block } => {
                let hash = block.hash();
                let h = block.header.height;
                let (ack, relay_peers, need_sync_peers) = {
                    let mut guard = shared.lock().expect("node state poisoned");
                    if guard.seen_blocks.contains(&hash) {
                        (
                            WireMessage::Ack {
                                accepted: true,
                                reason: "already seen".to_string(),
                            },
                            Vec::new(),
                            Vec::new(),
                        )
                    } else {
                        match guard.chain.add_block(block.clone()) {
                            Ok(()) => {
                                // Only mark seen after the block is genuinely accepted!
                                guard.seen_blocks.mark_new(hash);
                                println!(
                                    "P2P accepted block #{h} (new height={}, gossiping to {} peer(s))",
                                    guard.chain.height(),
                                    guard.peers.len()
                                );
                                (
                                    WireMessage::Ack {
                                        accepted: true,
                                        reason: format!("accepted block #{h}"),
                                    },
                                    guard.peers.clone(),
                                    Vec::new(),
                                )
                            }
                            Err(e) => {
                                // Do not ban honest miners who simply lost a PoW race (stale height/prev_hash).
                                let is_stale_race = matches!(
                                    e,
                                    ChainError::BadHeight { .. } | ChainError::BadPrevHash
                                );
                                let sync_targets = if is_stale_race {
                                    guard.peers.clone()
                                } else {
                                    if let Some(ip) = peer_ip {
                                        if guard.defense.record_violation(ip, PENALTY_INVALID_BLOCK) {
                                            eprintln!("Banned {ip} for repeated invalid blocks");
                                        }
                                    }
                                    Vec::new()
                                };
                                (
                                    WireMessage::Ack {
                                        accepted: false,
                                        reason: e.to_string(),
                                    },
                                    Vec::new(),
                                    sync_targets,
                                )
                            }
                        }
                    }
                };
                if !relay_peers.is_empty() {
                    spawn_gossip_block(relay_peers, network, block);
                }
                if !need_sync_peers.is_empty() {
                    // Single concurrent fork sync with 10s cooldown so fork floods cannot spawn unbounded threads.
                    static SYNC_IN_FLIGHT: std::sync::atomic::AtomicBool =
                        std::sync::atomic::AtomicBool::new(false);
                    static LAST_SYNC_MS: std::sync::atomic::AtomicU64 =
                        std::sync::atomic::AtomicU64::new(0);
                    let now_ms = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map(|d| d.as_millis() as u64)
                        .unwrap_or(0);
                    let prev_ms = LAST_SYNC_MS.load(std::sync::atomic::Ordering::Relaxed);
                    if now_ms.saturating_sub(prev_ms) >= 10_000
                        && !SYNC_IN_FLIGHT.swap(true, std::sync::atomic::Ordering::SeqCst)
                    {
                        LAST_SYNC_MS.store(now_ms, std::sync::atomic::Ordering::Relaxed);
                        let shared_bg = Arc::clone(&shared);
                        std::thread::spawn(move || {
                            for p in need_sync_peers.into_iter().take(4) {
                                let mut g = shared_bg.lock().expect("node state poisoned");
                                if let Ok((n, reorged)) = sync_from_peer(&mut g.chain, &p) {
                                    if reorged {
                                        println!(
                                            "Fork recovery: reorged onto {p} ({n} blocks, height={})",
                                            g.chain.height()
                                        );
                                        break;
                                    } else if n > 0 {
                                        println!(
                                            "Catch-up sync from {p} (+{n} blocks, height={})",
                                            g.chain.height()
                                        );
                                        break;
                                    }
                                }
                            }
                            SYNC_IN_FLIGHT.store(false, std::sync::atomic::Ordering::SeqCst);
                        });
                    }
                }
                ack
            }
            WireMessage::NewTx { tx } => {
                let txid = tx.txid();
                let txid_short = hex::encode(txid)[..16].to_string();
                let (ack, relay_peers) = {
                    let mut guard = shared.lock().expect("node state poisoned");
                    if !guard.seen_txs.mark_new(txid) {
                        (
                            WireMessage::Ack {
                                accepted: true,
                                reason: "already seen".to_string(),
                            },
                            Vec::new(),
                        )
                    } else {
                        match guard.chain.add_to_mempool(tx.clone()) {
                            Ok(()) => {
                                let _ = crate::storage::put_mempool_tx(&guard.chain.data_dir, &tx);
                                println!(
                                    "P2P accepted tx {txid_short}... (gossiping to {} peer(s))",
                                    guard.peers.len()
                                );
                                (
                                    WireMessage::Ack {
                                        accepted: true,
                                        reason: format!("accepted tx {txid_short}"),
                                    },
                                    guard.peers.clone(),
                                )
                            }
                            Err(e) => {
                                if let Some(ip) = peer_ip {
                                    if guard.defense.record_violation(ip, PENALTY_INVALID_TX) {
                                        eprintln!("Banned {ip} for repeated invalid transactions");
                                    }
                                }
                                (
                                    WireMessage::Ack {
                                        accepted: false,
                                        reason: e.to_string(),
                                    },
                                    Vec::new(),
                                )
                            }
                        }
                    }
                };
                if !relay_peers.is_empty() {
                    spawn_gossip_tx(relay_peers, network, tx);
                }
                ack
            }
            WireMessage::GetMempool => {
                let mut guard = shared.lock().expect("node state poisoned");
                let _ = guard.chain.refresh_mempool();
                // Cap batch size so even large post-quantum txs stay safely under the 8 MiB P2P frame limit.
                let mut txs = Vec::new();
                let mut total_bytes = 0usize;
                for tx in &guard.chain.mempool {
                    let est = tx.serialized_size() * 2;
                    if total_bytes + est > 5 * 1024 * 1024 || txs.len() >= 64 {
                        break;
                    }
                    total_bytes += est;
                    txs.push(tx.clone());
                }
                WireMessage::Mempool { txs }
            }
            _ => WireMessage::Ack {
                accepted: false,
                reason: "unsupported message".to_string(),
            },
        };

        ch.send_msg(&reply)?;
    }
}

/// Announces ourselves to a peer, discovers its known peers, and syncs heavier chain if needed.
fn bootstrap_peer(shared: &Arc<Mutex<NodeState>>, peer: &str) {
    let (network, self_addr) = {
        let guard = shared.lock().expect("node state poisoned");
        (guard.chain.network, guard.self_addr.clone())
    };

    if let Ok(mut ch) = connect_secure(peer, network) {
        let _ = ch.send_msg(&WireMessage::Announce {
            listen_addr: self_addr,
        });
        let _ = ch.recv_msg::<WireMessage>();

        if ch.send_msg(&WireMessage::GetPeers).is_ok() {
            if let Ok(WireMessage::Peers { addrs }) = ch.recv_msg::<WireMessage>() {
                let mut guard = shared.lock().expect("node state poisoned");
                for a in addrs {
                    guard.add_peer(&a);
                }
            }
        }
    }

    let mut guard = shared.lock().expect("node state poisoned");
    match sync_from_peer(&mut guard.chain, peer) {
        Ok((n, true)) => println!(
            "Reorganized onto heavier chain from {peer} ({n} blocks, new height={})",
            guard.chain.height()
        ),
        Ok((n, false)) if n > 0 => {
            println!("Synced {n} block(s) from {peer} (height={})", guard.chain.height())
        }
        Ok(_) => println!("Already on heaviest known chain vs {peer}"),
        Err(e) => eprintln!("Initial sync from {peer} failed: {e}"),
    }
}

/// Runs the listening QuantaCore P2P node server with peer discovery and gossip relay.
pub fn run_node(
    chain: Blockchain,
    bind_addr: &str,
    initial_peers: &[String],
    advertise_addr: Option<&str>,
) -> Result<(), P2pError> {
    let network = chain.network;
    let public_addr = advertise_addr
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(bind_addr)
        .to_string();
    let state = NodeState::new(chain, public_addr.clone(), initial_peers);
    let shared = Arc::new(Mutex::new(state));

    // Bind first so peers can immediately connect back after Announce.
    let listener = TcpListener::bind(bind_addr)?;
    println!(
        "QuantaCore P2P node listening on {bind_addr} (advertising {public_addr}, {network}, hybrid X25519 + ML-KEM-768, gossip enabled)"
    );

    // Bootstrap against initial seed peers (announce + discover peers + sync/reorg).
    let seeds: Vec<String> = initial_peers.to_vec();
    for peer in &seeds {
        bootstrap_peer(&shared, peer);
    }

    // Non-blocking background full-chain PoW/signature verification of the snapshot loaded from disk.
    // Releases the node mutex immediately so startup, gossip, and sync are never slowed down.
    {
        let (v_net, v_dir, v_blocks) = {
            let g = shared.lock().expect("node state poisoned");
            (g.chain.network, g.chain.data_dir.clone(), g.chain.blocks.clone())
        };
        std::thread::spawn(move || {
            let snapshot = Blockchain {
                network: v_net,
                data_dir: v_dir,
                blocks: v_blocks,
                utxos: HashMap::new(),
                coinbase_txids: HashSet::new(),
                total_issued: 0,
                mempool: Vec::new(),
            };
            let n = snapshot.blocks.len();
            match snapshot.verify_full_chain() {
                Ok(()) => println!("Background full-chain verify OK ({n} block(s) verified)."),
                Err(e) => eprintln!("CRITICAL: Background full-chain verify FAILED: {e}"),
            }
        });
    }

    // Periodic background sync so nodes never stay stuck on an old fork after a rejected block.
    {
        let bg_shared = Arc::clone(&shared);
        let bg_seeds = seeds.clone();
        std::thread::spawn(move || loop {
            std::thread::sleep(Duration::from_secs(15));
            let targets: Vec<String> = {
                let g = bg_shared.lock().expect("node state poisoned");
                let mut list = bg_seeds.clone();
                for p in &g.peers {
                    if !list.contains(p) {
                        list.push(p.clone());
                    }
                }
                list
            };
            for peer in targets.into_iter().take(6) {
                let mut g = bg_shared.lock().expect("node state poisoned");
                match sync_from_peer(&mut g.chain, &peer) {
                    Ok((n, true)) => println!(
                        "Periodic sync: reorged onto {peer} ({n} blocks, height={})",
                        g.chain.height()
                    ),
                    Ok((n, false)) if n > 0 => {
                        println!(
                            "Periodic sync: +{n} block(s) from {peer} (height={})",
                            g.chain.height()
                        )
                    }
                    _ => {}
                }
            }
        });
    }

    const MAX_ACTIVE_CONNS: usize = 64;
    const MAX_CONNS_PER_IP: usize = 8;
    let active_total = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let active_per_ip: Arc<Mutex<HashMap<IpAddr, usize>>> = Arc::new(Mutex::new(HashMap::new()));

    for incoming in listener.incoming() {
        match incoming {
            Ok(stream) => {
                if active_total.load(std::sync::atomic::Ordering::Relaxed) >= MAX_ACTIVE_CONNS {
                    continue;
                }
                let conn_ip = stream.peer_addr().ok().map(|a| a.ip());
                if let Some(ip) = conn_ip {
                    let mut guard = shared.lock().expect("node state poisoned");
                    if guard.defense.is_banned(ip) {
                        continue;
                    }
                    if !guard.defense.check_rate_limit(ip) {
                        eprintln!("Rate-limited connection from {ip}");
                        continue;
                    }
                    drop(guard);
                    let mut per_ip = active_per_ip.lock().expect("conn map poisoned");
                    let cnt = per_ip.entry(ip).or_insert(0);
                    if *cnt >= MAX_CONNS_PER_IP {
                        continue;
                    }
                    *cnt += 1;
                }
                active_total.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let peer_label = stream
                    .peer_addr()
                    .map(|a| a.to_string())
                    .unwrap_or_else(|_| "unknown".to_string());
                let state_clone = Arc::clone(&shared);
                let total_clone = Arc::clone(&active_total);
                let per_ip_clone = Arc::clone(&active_per_ip);
                std::thread::spawn(move || {
                    if let Err(e) = handle_peer_connection(stream, network, state_clone) {
                        eprintln!("Peer {peer_label} disconnected: {e}");
                    }
                    total_clone.fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
                    if let Some(ip) = conn_ip {
                        let mut per_ip = per_ip_clone.lock().expect("conn map poisoned");
                        if let Some(c) = per_ip.get_mut(&ip) {
                            *c = c.saturating_sub(1);
                            if *c == 0 {
                                per_ip.remove(&ip);
                            }
                        }
                    }
                });
            }
            Err(e) => eprintln!("Accept error: {e}"),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seen_cache_deduplicates_and_evicts() {
        let mut cache = SeenCache::new(2);
        let a = [1u8; 32];
        let b = [2u8; 32];
        let c = [3u8; 32];
        assert!(cache.mark_new(a));
        assert!(!cache.mark_new(a));
        assert!(cache.mark_new(b));
        assert!(cache.mark_new(c));
        // `a` should have been evicted when `c` entered.
        assert!(cache.mark_new(a));
    }

    #[test]
    fn peer_defense_bans_and_rate_limits() {
        let mut def = PeerDefense::new();
        let ip: IpAddr = "127.0.0.1".parse().unwrap();

        assert!(!def.is_banned(ip));
        assert!(!def.record_violation(ip, 50));
        assert!(!def.is_banned(ip));
        assert!(def.record_violation(ip, 50));
        assert!(def.is_banned(ip));
        assert_eq!(def.active_ban_count(), 1);

        let ip2: IpAddr = "192.0.2.1".parse().unwrap();
        for _ in 0..MAX_CONNS_PER_WINDOW {
            assert!(def.check_rate_limit(ip2));
        }
        assert!(!def.check_rate_limit(ip2));
    }

    #[test]
    fn peer_store_persists_and_reloads() {
        let dir = std::env::temp_dir().join(format!("qcr-peers-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let peers = vec!["127.0.0.1:9333".to_string(), "10.0.0.2:9333".to_string()];
        save_peers(&dir, &peers).expect("save peers");
        let loaded = load_peers(&dir);
        assert_eq!(loaded, peers);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
