//! Full-featured built-in Web Block Explorer (`HTTP/1.1` + JSON REST API) with zero extra dependencies.
//!
//! Features:
//! - Top Miners Leaderboard (`/api/miners`)
//! - Live Estimated Hashrate, Average Block Time & Next Retarget Countdown (`/api/status`)
//! - Universal Search: `qcr1...` address, TxID, block hash, or block height (`/api/search/<q>`)
//! - Address Balance + Recent Transaction History (`/api/address/<qcr1...>`)
//! - Paginated Block Browser (`/api/blocks?limit=25&offset=0`)
//! - Live P2P Mirror Mode (`--peer 127.0.0.1:9333`) so the Explorer runs alongside `quantacore-node`
//!   on a VPS with zero `redb` file-lock conflict!

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{IpAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::chain::Blockchain;
use crate::crypto::{algo_name, Address};
use crate::p2p::{broadcast_tx, fetch_peer_list, sync_from_peer};
use crate::params::{
    format_qcr, Network, COIN_NAME, COIN_TICKER, DEFAULT_MAINNET_SEEDS, MAX_SUPPLY, MAX_TX_BYTES,
    MIN_RELAY_FEE, RETARGET_INTERVAL,
};
use crate::pow::block_work;
use crate::tx::Transaction;

/// Runs the QuantaCore Web Block Explorer server at `bind_addr`.
///
/// When `peer_addr` is provided, maintains a dedicated chain mirror in `data_dir` and
/// automatically syncs new blocks from the peer every 3 seconds (avoids sharing `chain.redb`
/// locks with a running `quantacore-node`).
pub fn run_explorer(
    data_dir: &Path,
    bind_addr: &str,
    peer_addr: Option<&str>,
    network: Network,
) -> std::io::Result<()> {
    let dir = data_dir.to_path_buf();
    let peer_owned_opt: Option<String> = peer_addr.map(|s| s.to_string());
    let mirror: Option<Arc<Mutex<Blockchain>>> = if let Some(peer) = peer_addr {
        let mut chain = match Blockchain::load(&dir, Some(network)) {
            Ok(c) => c,
            Err(_) => Blockchain::init(&dir, network)
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e.to_string()))?,
        };
        let _ = sync_from_peer(&mut chain, peer);
        let shared = Arc::new(Mutex::new(chain));
        let bg = Arc::clone(&shared);
        let peer_owned = peer.to_string();
        std::thread::spawn(move || loop {
            std::thread::sleep(Duration::from_secs(3));
            let pending_to_retry = if let Ok(mut guard) = bg.lock() {
                if let Err(e) = sync_from_peer(&mut guard, &peer_owned) {
                    eprintln!("Explorer sync error from {peer_owned}: {e}");
                }
                let _ = guard.refresh_mempool();
                (guard.network, guard.mempool.clone())
            } else {
                continue;
            };
            // Retry broadcasting any persisted mempool transactions that haven't reached the node yet.
            for tx in pending_to_retry.1.iter().take(8) {
                let _ = broadcast_tx(&[peer_owned.clone()], pending_to_retry.0, tx);
            }
        });
        println!("  Sync Peer : {peer} (live mirror mode, {network})");
        Some(shared)
    } else {
        None
    };

    let listener = TcpListener::bind(bind_addr)?;
    println!("QuantaCore Web Block Explorer listening at http://{bind_addr}");
    println!("  Dashboard : http://{bind_addr}/");
    println!("  Wallet    : http://{bind_addr}/wallet");
    println!("  API       : /api/status | /api/blocks | /api/block/<h> | /api/miners | /api/address/<qcr1...> | /api/utxos/<qcr1...> | /api/tx/submit | /api/search/<q>");

    const MAX_HTTP_CONNS: usize = 64;
    const MAX_HTTP_PER_IP: usize = 16;
    let active_total = Arc::new(AtomicUsize::new(0));
    let active_per_ip: Arc<Mutex<HashMap<IpAddr, usize>>> = Arc::new(Mutex::new(HashMap::new()));

    for incoming in listener.incoming() {
        if let Ok(stream) = incoming {
            if active_total.load(Ordering::Relaxed) >= MAX_HTTP_CONNS {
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
            active_total.fetch_add(1, Ordering::Relaxed);
            let dir_clone = dir.clone();
            let mirror_clone = mirror.clone();
            let peer_clone = peer_owned_opt.clone();
            let total_clone = Arc::clone(&active_total);
            let per_ip_clone = Arc::clone(&active_per_ip);
            std::thread::spawn(move || {
                let _ = handle_http(stream, &dir_clone, mirror_clone, peer_clone, network);
                total_clone.fetch_sub(1, Ordering::Relaxed);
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

fn with_chain<F>(
    data_dir: &Path,
    mirror: &Option<Arc<Mutex<Blockchain>>>,
    f: F,
) -> (u16, &'static str, String)
where
    F: FnOnce(&Blockchain) -> (u16, &'static str, String),
{
    if let Some(m) = mirror {
        match m.lock() {
            Ok(guard) => f(&guard),
            Err(_) => (
                500,
                "application/json",
                r#"{"error":"explorer state lock error"}"#.to_string(),
            ),
        }
    } else {
        match Blockchain::load(data_dir, None) {
            Ok(chain) => f(&chain),
            Err(e) => (
                500,
                "application/json",
                serde_json::json!({ "error": e.to_string() }).to_string(),
            ),
        }
    }
}

fn read_http_request(stream: &mut TcpStream) -> std::io::Result<(String, String, Vec<u8>)> {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let deadline = Instant::now() + Duration::from_secs(15);
    let mut data = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];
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
            return Ok((String::new(), String::new(), Vec::new()));
        }
        data.extend_from_slice(&chunk[..n]);
        if let Some(pos) = data.windows(4).position(|w| w == b"\r\n\r\n") {
            header_end = pos + 4;
            break;
        }
        if data.len() > 64 * 1024 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "HTTP headers too large",
            ));
        }
    }

    let head = String::from_utf8_lossy(&data[..header_end]).to_string();
    let first_line = head.lines().next().unwrap_or("");
    let mut parts = first_line.split_whitespace();
    let method = parts.next().unwrap_or("GET").to_string();
    let path = parts.next().unwrap_or("/").to_string();

    let content_length: usize = head
        .lines()
        .find_map(|line| {
            let (k, v) = line.split_once(':')?;
            if k.trim().eq_ignore_ascii_case("content-length") {
                v.trim().parse().ok()
            } else {
                None
            }
        })
        .unwrap_or(0);

    // Cap request body to safely hold hex-encoded MAX_TX_BYTES (~4 MiB + overhead).
    let max_body = MAX_TX_BYTES * 2 + 64 * 1024;
    if content_length > max_body {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "request body too large",
        ));
    }

    let mut body = data[header_end..].to_vec();
    while body.len() < content_length {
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
        if body.len() > max_body {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "request body too large",
            ));
        }
    }
    if body.len() > content_length {
        body.truncate(content_length);
    }

    Ok((method, path, body))
}

fn handle_http(
    mut stream: TcpStream,
    data_dir: &PathBuf,
    mirror: Option<Arc<Mutex<Blockchain>>>,
    peer_addr: Option<String>,
    network: Network,
) -> std::io::Result<()> {
    let (method, path, req_body) = match read_http_request(&mut stream) {
        Ok(v) => v,
        Err(e) => {
            let msg = serde_json::json!({ "error": e.to_string() }).to_string();
            let resp = format!(
                "HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\nContent-Length: {}\r\nAccess-Control-Allow-Origin: *\r\nConnection: close\r\n\r\n{msg}",
                msg.len()
            );
            stream.write_all(resp.as_bytes())?;
            return stream.flush();
        }
    };
    if path.is_empty() {
        return Ok(());
    }
    if method.eq_ignore_ascii_case("OPTIONS") {
        let resp = "HTTP/1.1 204 No Content\r\nAccess-Control-Allow-Origin: *\r\nAccess-Control-Allow-Methods: GET, POST, OPTIONS\r\nAccess-Control-Allow-Headers: Content-Type\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        stream.write_all(resp.as_bytes())?;
        return stream.flush();
    }
    let (route, query) = path.split_once('?').unwrap_or((path.as_str(), ""));

    let (status, content_type, body): (u16, &'static str, Vec<u8>) = match route {
        "/" | "/index.html" => (
            200,
            "text/html; charset=utf-8",
            render_index_html().into_bytes(),
        ),
        "/logo.svg" => (
            200,
            "image/svg+xml",
            include_str!("../assets/quantacore-logo.svg")
                .as_bytes()
                .to_vec(),
        ),
        "/wallet" | "/wallet/" | "/wallet/index.html" => (
            200,
            "text/html; charset=utf-8",
            include_str!("../wallet/index.html").as_bytes().to_vec(),
        ),
        "/wallet/manifest.webmanifest" => (
            200,
            "application/manifest+json",
            include_str!("../wallet/manifest.webmanifest")
                .as_bytes()
                .to_vec(),
        ),
        "/wallet/sw.js" => (
            200,
            "application/javascript; charset=utf-8",
            include_str!("../wallet/sw.js").as_bytes().to_vec(),
        ),
        "/wallet/pkg/quantacore_wasm.js" => serve_wallet_asset("quantacore_wasm.js", "application/javascript; charset=utf-8"),
        "/wallet/pkg/quantacore_wasm_bg.wasm" => serve_wallet_asset("quantacore_wasm_bg.wasm", "application/wasm"),
        "/api/status" => {
            let (s, ct, b) = with_chain(data_dir, &mirror, handle_status);
            (s, ct, b.into_bytes())
        }
        "/api/blocks" => {
            let (s, ct, b) = with_chain(data_dir, &mirror, |c| handle_blocks(c, query));
            (s, ct, b.into_bytes())
        }
        "/api/miners" => {
            let (s, ct, b) = with_chain(data_dir, &mirror, handle_miners);
            (s, ct, b.into_bytes())
        }
        "/api/richlist" => {
            let (s, ct, b) = with_chain(data_dir, &mirror, handle_richlist);
            (s, ct, b.into_bytes())
        }
        "/api/charts" => {
            let (s, ct, b) = with_chain(data_dir, &mirror, |c| handle_charts(c, query));
            (s, ct, b.into_bytes())
        }
        "/api/peers" => {
            let (s, ct, b) = handle_peers(data_dir, &mirror, &peer_addr, network);
            (s, ct, b.into_bytes())
        }
        "/api/node-heroes" => {
            let (s, ct, b) = handle_node_heroes();
            (s, ct, b.into_bytes())
        }
        "/api/tx/submit" if method.eq_ignore_ascii_case("POST") => {
            let (s, ct, b) = handle_tx_submit(data_dir, &mirror, &peer_addr, &req_body);
            (s, ct, b.into_bytes())
        }
        _ if route.starts_with("/api/block/") => {
            let h_str = &route["/api/block/".len()..];
            let (s, ct, b) = with_chain(data_dir, &mirror, |c| handle_block_detail(c, h_str));
            (s, ct, b.into_bytes())
        }
        _ if route.starts_with("/api/address/") => {
            let addr_str = &route["/api/address/".len()..];
            let (s, ct, b) = with_chain(data_dir, &mirror, |c| handle_address(c, addr_str));
            (s, ct, b.into_bytes())
        }
        _ if route.starts_with("/api/utxos/") => {
            let addr_str = &route["/api/utxos/".len()..];
            let (s, ct, b) = with_chain(data_dir, &mirror, |c| handle_utxos(c, addr_str));
            (s, ct, b.into_bytes())
        }
        _ if route.starts_with("/api/search/") => {
            let q = percent_decode(&route["/api/search/".len()..]);
            let (s, ct, b) = with_chain(data_dir, &mirror, |c| handle_search(c, &q));
            (s, ct, b.into_bytes())
        }
        _ => (
            404,
            "application/json",
            br#"{"error":"not found"}"#.to_vec(),
        ),
    };

    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        404 => "Not Found",
        _ => "Internal Server Error",
    };
    let header = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nAccess-Control-Allow-Origin: *\r\nAccess-Control-Allow-Methods: GET, POST, OPTIONS\r\nAccess-Control-Allow-Headers: Content-Type\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(header.as_bytes())?;
    stream.write_all(&body)?;
    stream.flush()
}

fn serve_wallet_asset(filename: &str, content_type: &'static str) -> (u16, &'static str, Vec<u8>) {
    let candidates = [
        PathBuf::from("wallet").join("pkg").join(filename),
        PathBuf::from("/opt/quantacore/wallet/pkg").join(filename),
    ];
    for path in &candidates {
        if let Ok(bytes) = std::fs::read(path) {
            return (200, content_type, bytes);
        }
    }
    (
        404,
        "application/json",
        serde_json::json!({
            "error": format!("WASM wallet asset '{filename}' not found on server. Build wasm-wallet and copy pkg/ to wallet/pkg/.")
        })
        .to_string()
        .into_bytes(),
    )
}

fn percent_decode(s: &str) -> String {
    s.replace("%23", "#").replace("%20", " ").trim().to_string()
}

fn handle_status(chain: &Blockchain) -> (u16, &'static str, String) {
    let tip_h = chain.height();
    // Estimate average block time & hashrate across the trailing 10 blocks.
    let window = tip_h.min(RETARGET_INTERVAL);
    let (avg_secs, est_hps) = if window > 0 {
        let end_ts = chain.blocks[tip_h as usize].header.timestamp;
        let start_ts = chain.blocks[(tip_h - window) as usize].header.timestamp;
        let elapsed = end_ts.saturating_sub(start_ts).max(1) as f64;
        let avg = elapsed / window as f64;
        let work_sum: u128 = chain.blocks[((tip_h - window) as usize + 1)..=tip_h as usize]
            .iter()
            .fold(0u128, |acc, b| acc.saturating_add(block_work(b.header.bits)));
        let hps = work_sum as f64 / elapsed;
        (avg, hps)
    } else {
        (0.0, 0.0)
    };
    let next_h = tip_h + 1;
    let rem = next_h % RETARGET_INTERVAL;
    let next_retarget_in = if rem == 0 { 1 } else { RETARGET_INTERVAL - rem + 1 };

    let json = serde_json::json!({
        "coin": COIN_NAME,
        "ticker": COIN_TICKER,
        "network": chain.network.name(),
        "height": tip_h,
        "genesis_hash": hex::encode(chain.blocks[0].hash()),
        "tip_hash": hex::encode(chain.tip().hash()),
        "difficulty_bits": format!("0x{:08x}", chain.tip().header.bits),
        "total_work": chain.total_work().to_string(),
        "total_issued_qcr": format_qcr(chain.total_issued),
        "version": "0.16.0",
        "max_supply_qcr": format_qcr(MAX_SUPPLY),
        "utxo_count": chain.utxos.len(),
        "mempool_len": chain.mempool.len(),
        "avg_block_time_secs": format!("{avg_secs:.1}"),
        "est_hashrate_hps": format!("{est_hps:.1}"),
        "next_retarget_in": next_retarget_in
    });
    (200, "application/json", json.to_string())
}

fn handle_blocks(chain: &Blockchain, query: &str) -> (u16, &'static str, String) {
    let limit: usize = query
        .split('&')
        .find_map(|kv| kv.strip_prefix("limit="))
        .and_then(|v| v.parse().ok())
        .unwrap_or(20)
        .clamp(1, 100);
    let offset: usize = query
        .split('&')
        .find_map(|kv| kv.strip_prefix("offset="))
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);

    let total = chain.blocks.len();
    let blocks: Vec<serde_json::Value> = chain
        .blocks
        .iter()
        .rev()
        .skip(offset)
        .take(limit)
        .map(|b| {
            let miner = b
                .transactions
                .first()
                .and_then(|t| t.outputs.first())
                .map(|o| o.address().encode())
                .unwrap_or_default();
            serde_json::json!({
                "height": b.header.height,
                "hash": hex::encode(b.hash()),
                "prev_hash": hex::encode(b.header.prev_hash),
                "bits": format!("0x{:08x}", b.header.bits),
                "nonce": b.header.nonce,
                "timestamp": b.header.timestamp,
                "tx_count": b.transactions.len(),
                "miner": miner
            })
        })
        .collect();
    let json = serde_json::json!({
        "total": total,
        "offset": offset,
        "limit": limit,
        "blocks": blocks
    });
    (200, "application/json", json.to_string())
}

fn is_public_peer_addr(addr: &str) -> bool {
    let sock: std::net::SocketAddr = match addr.trim().parse() {
        Ok(s) => s,
        Err(_) => return false,
    };
    match sock.ip() {
        std::net::IpAddr::V4(ip) => {
            let o = ip.octets();
            let is_cgnat_tailscale = o[0] == 100 && (64..=127).contains(&o[1]);
            !ip.is_loopback()
                && !ip.is_private()
                && !ip.is_link_local()
                && !ip.is_unspecified()
                && !ip.is_broadcast()
                && !ip.is_multicast()
                && !is_cgnat_tailscale
        }
        std::net::IpAddr::V6(ip) => {
            let is_ula = (ip.segments()[0] & 0xfe00) == 0xfc00;
            !ip.is_loopback() && !ip.is_unspecified() && !ip.is_multicast() && !is_ula
        }
    }
}

fn is_peer_online(addr: &str) -> bool {
    match addr.trim().parse::<std::net::SocketAddr>() {
        Ok(sock) => TcpStream::connect_timeout(&sock, Duration::from_millis(600)).is_ok(),
        Err(_) => false,
    }
}

fn handle_peers(
    data_dir: &Path,
    mirror: &Option<Arc<Mutex<Blockchain>>>,
    peer_addr: &Option<String>,
    fallback_net: Network,
) -> (u16, &'static str, String) {
    let net = mirror
        .as_ref()
        .and_then(|m| m.lock().ok().map(|g| g.network))
        .unwrap_or(fallback_net);

    let mut peers: Vec<String> = Vec::new();
    let mut source = "seed_config";
    if let Some(peer) = peer_addr {
        if let Ok(list) = fetch_peer_list(peer, net) {
            peers = list;
            source = "live_p2p";
        }
    }
    if peers.is_empty() {
        let peers_path = data_dir.join("peers.json");
        if let Ok(raw) = std::fs::read_to_string(peers_path) {
            if let Ok(list) = serde_json::from_str::<Vec<String>>(&raw) {
                peers = list;
                source = "peers_json";
            }
        }
    }

    let seeds: Vec<&str> = match net {
        Network::Mainnet => DEFAULT_MAINNET_SEEDS.to_vec(),
        Network::Devnet => Vec::new(),
    };
    let mut candidates: Vec<String> = Vec::new();
    for s in &seeds {
        let st = (*s).to_string();
        if is_public_peer_addr(&st) && !candidates.contains(&st) {
            candidates.push(st);
        }
    }
    for p in &peers {
        if is_public_peer_addr(p) && !candidates.contains(p) {
            candidates.push(p.clone());
        }
    }

    // Only list public nodes that are actually reachable right now.
    let online_peers: Vec<String> = candidates
        .into_iter()
        .filter(|addr| is_peer_online(addr))
        .collect();

    (
        200,
        "application/json",
        serde_json::json!({
            "network": net.name(),
            "source": source,
            "node_count": online_peers.len(),
            "seed_nodes": seeds,
            "peers": online_peers
        })
        .to_string(),
    )
}

fn handle_richlist(chain: &Blockchain) -> (u16, &'static str, String) {
    let mut balances: HashMap<String, (u64, usize)> = HashMap::new(); // addr -> (total_quanta, utxos)
    for entry in chain.utxos.values() {
        let addr = entry.output.address().encode();
        let row = balances.entry(addr).or_insert((0, 0));
        row.0 = row.0.saturating_add(entry.output.amount);
        row.1 += 1;
    }
    let total_issued = chain.total_issued.max(1) as f64;
    let mut rows: Vec<(String, u64, usize)> = balances
        .into_iter()
        .map(|(a, (amt, cnt))| (a, amt, cnt))
        .collect();
    rows.sort_by(|a, b| b.1.cmp(&a.1));

    let list: Vec<serde_json::Value> = rows
        .into_iter()
        .take(25)
        .map(|(addr, amt, cnt)| {
            let share = (amt as f64 / total_issued) * 100.0;
            serde_json::json!({
                "address": addr,
                "balance_qcr": format_qcr(amt),
                "utxo_count": cnt,
                "share_pct": format!("{share:.2}")
            })
        })
        .collect();
    (200, "application/json", serde_json::Value::Array(list).to_string())
}

fn handle_charts(chain: &Blockchain, query: &str) -> (u16, &'static str, String) {
    let limit: usize = query
        .split('&')
        .find_map(|kv| kv.strip_prefix("points="))
        .and_then(|v| v.parse().ok())
        .unwrap_or(60)
        .clamp(10, 200);

    let len = chain.blocks.len();
    let start = len.saturating_sub(limit).max(1);
    let mut points = Vec::new();
    for i in start..len {
        let blk = &chain.blocks[i];
        let prev = &chain.blocks[i - 1];
        let dt = blk.header.timestamp.saturating_sub(prev.header.timestamp);
        // 10-block rolling window removes single-block luck spikes from the hashrate chart.
        let win_start = i.saturating_sub(10).max(1);
        let mut work_sum = 0u128;
        let mut time_sum = 0u64;
        for j in win_start..=i {
            work_sum = work_sum.saturating_add(block_work(chain.blocks[j].header.bits));
            time_sum = time_sum.saturating_add(
                chain.blocks[j]
                    .header
                    .timestamp
                    .saturating_sub(chain.blocks[j - 1].header.timestamp),
            );
        }
        let hps = work_sum as f64 / (time_sum.max(1) as f64);
        points.push(serde_json::json!({
            "height": blk.header.height,
            "timestamp": blk.header.timestamp,
            "block_time_secs": dt,
            "work": block_work(blk.header.bits) as u64,
            "est_hps": (hps * 10.0).round() / 10.0,
            "bits": format!("0x{:08x}", blk.header.bits)
        }));
    }
    (
        200,
        "application/json",
        serde_json::json!({
            "target_block_time_secs": 60,
            "points": points
        })
        .to_string(),
    )
}

fn handle_miners(chain: &Blockchain) -> (u16, &'static str, String) {
    let mut stats: HashMap<String, (u64, u64)> = HashMap::new(); // addr -> (blocks, reward_quanta)
    let mut total_mined = 0u64;

    // Skip genesis burn block #0 when computing miner leaderboard.
    for blk in chain.blocks.iter().skip(1) {
        if let Some(cb) = blk.transactions.first() {
            if let Some(out) = cb.outputs.first() {
                let addr = out.address().encode();
                let entry = stats.entry(addr).or_insert((0, 0));
                entry.0 += 1;
                entry.1 = entry.1.saturating_add(out.amount);
                total_mined += 1;
            }
        }
    }

    let mut rows: Vec<(String, u64, u64)> = stats
        .into_iter()
        .map(|(a, (cnt, amt))| (a, cnt, amt))
        .collect();
    rows.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| b.2.cmp(&a.2)));

    let list: Vec<serde_json::Value> = rows
        .into_iter()
        .take(25)
        .map(|(addr, count, reward)| {
            let share = if total_mined > 0 {
                (count as f64 / total_mined as f64) * 100.0
            } else {
                0.0
            };
            serde_json::json!({
                "address": addr,
                "blocks": count,
                "share_pct": format!("{share:.1}"),
                "total_reward_qcr": format_qcr(reward)
            })
        })
        .collect();
    (200, "application/json", serde_json::Value::Array(list).to_string())
}

fn block_to_json(chain: &Blockchain, height: u64) -> Option<serde_json::Value> {
    let blk = chain.blocks.get(height as usize)?;
    let confirmations = chain.height().saturating_sub(height) + 1;
    let txs: Vec<serde_json::Value> = blk
        .transactions
        .iter()
        .map(|tx| {
            let outputs: Vec<serde_json::Value> = tx
                .outputs
                .iter()
                .map(|o| {
                    serde_json::json!({
                        "address": o.address().encode(),
                        "amount_qcr": format_qcr(o.amount),
                        "algo": algo_name(o.algo_id)
                    })
                })
                .collect();
            let algo = tx
                .inputs
                .first()
                .map(|i| algo_name(i.algo_id))
                .unwrap_or("coinbase");
            serde_json::json!({
                "txid": hex::encode(tx.txid()),
                "is_coinbase": tx.is_coinbase(),
                "algo": if tx.is_coinbase() { "Coinbase" } else { algo },
                "outputs": outputs
            })
        })
        .collect();
    Some(serde_json::json!({
        "height": blk.header.height,
        "hash": hex::encode(blk.hash()),
        "prev_hash": hex::encode(blk.header.prev_hash),
        "merkle_root": hex::encode(blk.header.merkle_root),
        "bits": format!("0x{:08x}", blk.header.bits),
        "nonce": blk.header.nonce,
        "timestamp": blk.header.timestamp,
        "confirmations": confirmations,
        "transactions": txs
    }))
}

fn handle_block_detail(chain: &Blockchain, h_str: &str) -> (u16, &'static str, String) {
    let height: u64 = match h_str.trim().trim_start_matches('#').parse() {
        Ok(h) => h,
        Err(_) => {
            return (
                400,
                "application/json",
                r#"{"error":"invalid block height"}"#.to_string(),
            )
        }
    };
    match block_to_json(chain, height) {
        Some(json) => (200, "application/json", json.to_string()),
        None => (
            404,
            "application/json",
            r#"{"error":"block not found"}"#.to_string(),
        ),
    }
}

fn build_address_json(chain: &Blockchain, addr: &Address) -> serde_json::Value {
    let bal = chain.balance_of(addr);
    let mut history = Vec::new();
    let tip_h = chain.height();

    for blk in chain.blocks.iter().rev() {
        if history.len() >= 50 {
            break;
        }
        for tx in &blk.transactions {
            let mut matched_out = 0u64;
            let mut hit = false;
            for out in &tx.outputs {
                if out.algo_id == addr.algo_id && out.recipient_hash == addr.pubkey_hash {
                    matched_out = matched_out.saturating_add(out.amount);
                    hit = true;
                }
            }
            if hit {
                history.push(serde_json::json!({
                    "height": blk.header.height,
                    "confirmations": tip_h.saturating_sub(blk.header.height) + 1,
                    "txid": hex::encode(tx.txid()),
                    "is_coinbase": tx.is_coinbase(),
                    "received_qcr": format_qcr(matched_out)
                }));
                if history.len() >= 50 {
                    break;
                }
            }
        }
    }

    serde_json::json!({
        "address": addr.encode(),
        "spendable_qcr": format_qcr(bal.spendable),
        "immature_qcr": format_qcr(bal.immature),
        "utxo_count": bal.utxo_count,
        "history": history
    })
}

fn handle_address(chain: &Blockchain, addr_str: &str) -> (u16, &'static str, String) {
    let addr = match Address::decode(addr_str.trim()) {
        Ok(a) => a,
        Err(e) => {
            return (
                400,
                "application/json",
                serde_json::json!({ "error": format!("invalid address: {e}") }).to_string(),
            )
        }
    };
    (
        200,
        "application/json",
        build_address_json(chain, &addr).to_string(),
    )
}

fn handle_utxos(chain: &Blockchain, addr_str: &str) -> (u16, &'static str, String) {
    let addr = match Address::decode(addr_str.trim()) {
        Ok(a) => a,
        Err(e) => {
            return (
                400,
                "application/json",
                serde_json::json!({ "error": format!("invalid address: {e}") }).to_string(),
            )
        }
    };
    let tip_h = chain.height();
    let maturity = chain.network.coinbase_maturity();
    let mut spendable = 0u64;
    let mut immature = 0u64;
    let mut utxos = Vec::new();

    for (op, entry) in &chain.utxos {
        if entry.output.algo_id == addr.algo_id && entry.output.recipient_hash == addr.pubkey_hash {
            let confs = tip_h.saturating_sub(entry.height) + 1;
            let is_spendable = !entry.is_coinbase || confs >= maturity;
            if is_spendable {
                spendable = spendable.saturating_add(entry.output.amount);
            } else {
                immature = immature.saturating_add(entry.output.amount);
            }
            utxos.push(serde_json::json!({
                "txid": hex::encode(op.txid),
                "vout": op.vout,
                "amount": entry.output.amount,
                "amount_qcr": format_qcr(entry.output.amount),
                "height": entry.height,
                "confirmations": confs,
                "is_coinbase": entry.is_coinbase,
                "spendable": is_spendable,
                "algo_id": entry.output.algo_id,
                "recipient_hash": hex::encode(entry.output.recipient_hash)
            }));
        }
    }
    // Sort largest spendable UTXOs first to minimize input count (smaller PQC tx size).
    utxos.sort_by(|a, b| {
        let sa = a["spendable"].as_bool().unwrap_or(false);
        let sb = b["spendable"].as_bool().unwrap_or(false);
        sb.cmp(&sa).then_with(|| {
            b["amount"]
                .as_u64()
                .unwrap_or(0)
                .cmp(&a["amount"].as_u64().unwrap_or(0))
        })
    });

    (
        200,
        "application/json",
        serde_json::json!({
            "address": addr.encode(),
            "network": chain.network.name(),
            "height": tip_h,
            "coinbase_maturity": maturity,
            "min_relay_fee": MIN_RELAY_FEE,
            "min_relay_fee_qcr": format_qcr(MIN_RELAY_FEE),
            "spendable": spendable,
            "spendable_qcr": format_qcr(spendable),
            "immature": immature,
            "immature_qcr": format_qcr(immature),
            "utxos": utxos
        })
        .to_string(),
    )
}

fn handle_tx_submit(
    data_dir: &Path,
    mirror: &Option<Arc<Mutex<Blockchain>>>,
    peer_addr: &Option<String>,
    req_body: &[u8],
) -> (u16, &'static str, String) {
    #[derive(serde::Deserialize)]
    struct SubmitReq {
        tx: Option<Transaction>,
        tx_hex: Option<String>,
    }

    let req: SubmitReq = match serde_json::from_slice(req_body) {
        Ok(r) => r,
        Err(e) => {
            return (
                400,
                "application/json",
                serde_json::json!({ "error": format!("invalid JSON payload: {e}") }).to_string(),
            )
        }
    };

    let tx: Transaction = if let Some(t) = req.tx {
        t
    } else if let Some(hex_str) = req.tx_hex {
        let raw = match hex::decode(hex_str.trim()) {
            Ok(b) => b,
            Err(e) => {
                return (
                    400,
                    "application/json",
                    serde_json::json!({ "error": format!("invalid tx_hex: {e}") }).to_string(),
                )
            }
        };
        match bincode::deserialize(&raw) {
            Ok(t) => t,
            Err(e) => {
                return (
                    400,
                    "application/json",
                    serde_json::json!({ "error": format!("invalid bincode tx: {e}") }).to_string(),
                )
            }
        }
    } else {
        return (
            400,
            "application/json",
            r#"{"error":"provide either 'tx' (JSON) or 'tx_hex' (bincode hex)"}"#.to_string(),
        );
    };

    let network = if let Some(m) = mirror {
        match m.lock() {
            Ok(mut chain) => {
                let net = chain.network;
                if let Err(e) = chain.add_to_mempool(tx.clone()) {
                    return (
                        400,
                        "application/json",
                        serde_json::json!({ "error": e.to_string() }).to_string(),
                    );
                }
                if let Err(e) = crate::storage::put_mempool_tx(&chain.data_dir, &tx) {
                    return (
                        500,
                        "application/json",
                        serde_json::json!({ "error": format!("failed to persist mempool tx: {e}") })
                            .to_string(),
                    );
                }
                net
            }
            Err(_) => {
                return (
                    500,
                    "application/json",
                    r#"{"error":"explorer state lock error"}"#.to_string(),
                )
            }
        }
    } else {
        match Blockchain::load(data_dir, None) {
            Ok(mut chain) => {
                let net = chain.network;
                if let Err(e) = chain.add_to_mempool(tx.clone()) {
                    return (
                        400,
                        "application/json",
                        serde_json::json!({ "error": e.to_string() }).to_string(),
                    );
                }
                if let Err(e) = crate::storage::put_mempool_tx(&chain.data_dir, &tx) {
                    return (
                        500,
                        "application/json",
                        serde_json::json!({ "error": format!("failed to persist mempool tx: {e}") })
                            .to_string(),
                    );
                }
                net
            }
            Err(e) => {
                return (
                    500,
                    "application/json",
                    serde_json::json!({ "error": e.to_string() }).to_string(),
                )
            }
        }
    };

    let txid = hex::encode(tx.txid());
    let size_bytes = tx.serialized_size();
    let mut broadcast_results = Vec::new();
    let mut any_ok = false;
    if let Some(peer) = peer_addr {
        for (p, outcome) in broadcast_tx(&[peer.clone()], network, &tx) {
            match outcome {
                Ok(()) => {
                    any_ok = true;
                    broadcast_results.push(serde_json::json!({ "peer": p, "ok": true }));
                }
                Err(e) => broadcast_results.push(
                    serde_json::json!({ "peer": p, "ok": false, "error": e.to_string() }),
                ),
            }
        }
        if !any_ok {
            return (
                502,
                "application/json",
                serde_json::json!({
                    "ok": false,
                    "error": "transaction failed to broadcast to peer node",
                    "txid": txid,
                    "size_bytes": size_bytes,
                    "broadcast": broadcast_results
                })
                .to_string(),
            );
        }
    }

    (
        200,
        "application/json",
        serde_json::json!({
            "ok": true,
            "txid": txid,
            "size_bytes": size_bytes,
            "broadcast": broadcast_results
        })
        .to_string(),
    )
}

fn handle_search(chain: &Blockchain, query: &str) -> (u16, &'static str, String) {
    let q = query.trim();
    if q.is_empty() {
        return (400, "application/json", r#"{"error":"empty query"}"#.to_string());
    }
    // 1. Address lookup
    if q.starts_with("qcr1") {
        if let Ok(addr) = Address::decode(q) {
            let data = build_address_json(chain, &addr);
            return (
                200,
                "application/json",
                serde_json::json!({ "type": "address", "data": data }).to_string(),
            );
        }
    }
    // 2. Block height lookup
    if let Ok(h) = q.trim_start_matches('#').parse::<u64>() {
        if let Some(blk) = block_to_json(chain, h) {
            return (
                200,
                "application/json",
                serde_json::json!({ "type": "block", "data": blk }).to_string(),
            );
        }
    }
    // 3. Block hash or TxID lookup (64-char hex)
    if q.len() == 64 {
        let lower = q.to_lowercase();
        for blk in chain.blocks.iter().rev() {
            if hex::encode(blk.hash()) == lower {
                if let Some(b) = block_to_json(chain, blk.header.height) {
                    return (
                        200,
                        "application/json",
                        serde_json::json!({ "type": "block", "data": b }).to_string(),
                    );
                }
            }
            for tx in &blk.transactions {
                if hex::encode(tx.txid()) == lower {
                    let confs = chain.height().saturating_sub(blk.header.height) + 1;
                    let outputs: Vec<serde_json::Value> = tx
                        .outputs
                        .iter()
                        .map(|o| {
                            serde_json::json!({
                                "address": o.address().encode(),
                                "amount_qcr": format_qcr(o.amount)
                            })
                        })
                        .collect();
                    return (
                        200,
                        "application/json",
                        serde_json::json!({
                            "type": "tx",
                            "data": {
                                "txid": lower,
                                "height": blk.header.height,
                                "confirmations": confs,
                                "is_coinbase": tx.is_coinbase(),
                                "outputs": outputs
                            }
                        })
                        .to_string(),
                    );
                }
            }
        }
    }
    (
        404,
        "application/json",
        r#"{"error":"No matching address, block, or TxID found"}"#.to_string(),
    )
}

fn render_index_html() -> String {
    r##"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>QuantaCore (QCR) Block Explorer</title>
<link rel="icon" type="image/svg+xml" href="/logo.svg" />
<style>
  :root { color-scheme: dark; }
  body { margin: 0; font-family: system-ui, -apple-system, Segoe UI, sans-serif; background: #0b0f17; color: #e6edf3; }
  .wrap { max-width: 1380px; margin: 0 auto; padding: 20px; }
  .table-wrap { width: 100%; overflow-x: auto; -webkit-overflow-scrolling: touch; }
  .side-scroll { max-height: 300px; overflow-y: auto; border: 1px solid #243047; border-radius: 10px; }
  .side-scroll table { border: 0; border-radius: 0; }
  .side-scroll thead th { position: sticky; top: 0; z-index: 1; }
  h1 { margin: 0 0 4px; color: #5ad2ff; font-size: 26px; display: flex; align-items: center; gap: 10px; }
  .sub { color: #8b949e; font-size: 13px; margin-bottom: 18px; }
  .cards { display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 10px; margin-bottom: 18px; }
  .card { background: #141b29; border: 1px solid #243047; border-radius: 10px; padding: 13px; }
  .k { color: #8b949e; font-size: 11px; margin-bottom: 5px; text-transform: uppercase; letter-spacing: .04em; }
  .v { font-size: 16px; font-weight: 600; font-family: ui-monospace, SFMono-Regular, monospace; }
  .search { display: flex; gap: 8px; margin-bottom: 16px; }
  input { flex: 1; background: #141b29; border: 1px solid #243047; color: #e6edf3; border-radius: 8px; padding: 10px 12px; font-family: ui-monospace, monospace; }
  button { background: #1f6feb; color: #fff; border: 0; border-radius: 8px; padding: 9px 14px; cursor: pointer; font-weight: 600; }
  button:hover { background: #388bfd; }
  button.sec { background: #212b3d; }
  button:disabled { opacity: 0.4; cursor: default; }
  .grid2 { display: grid; grid-template-columns: 1.35fr 1fr; gap: 16px; }
  .charts { display: grid; grid-template-columns: 1fr 1fr; gap: 14px; margin-bottom: 16px; }
  @media (max-width: 860px) { .grid2, .charts { grid-template-columns: 1fr; } }
  svg.chart { width: 100%; height: 120px; display: block; margin-top: 6px; }
  table { width: 100%; border-collapse: collapse; background: #141b29; border: 1px solid #243047; border-radius: 10px; overflow: hidden; }
  th, td { text-align: left; padding: 9px 11px; border-bottom: 1px solid #1e2738; font-size: 12px; font-family: ui-monospace, monospace; }
  th { background: #1a2334; color: #8b949e; font-family: system-ui, sans-serif; font-weight: 600; }
  tr:last-child td { border-bottom: 0; }
  .pager { display: flex; justify-content: space-between; align-items: center; margin-top: 10px; font-size: 12px; color: #8b949e; }
  .ok { color: #56d364; } .err { color: #f85149; } .mono { font-family: ui-monospace, monospace; font-size: 12px; }
  .section-title { margin: 0 0 8px; font-size: 14px; color: #c9d1d9; }
  .hero { background: linear-gradient(135deg, #111c33 0%, #0e1626 100%); border: 1px solid #284066; border-radius: 14px; padding: 18px 20px; margin-bottom: 18px; }
  .hero-title { margin: 0 0 6px; font-size: 18px; font-weight: 700; color: #e6edf3; }
  .hero-desc { margin: 0 0 12px; font-size: 13px; color: #9fb1c9; line-height: 1.5; max-width: 820px; }
  .badges { display: flex; flex-wrap: wrap; gap: 7px; margin-bottom: 14px; }
  .badge { font-size: 11px; font-weight: 600; padding: 4px 10px; border-radius: 999px; background: #192844; border: 1px solid #2c4a7a; color: #7ce8ff; }
  .steps { display: grid; grid-template-columns: repeat(auto-fit, minmax(210px, 1fr)); gap: 10px; margin-bottom: 12px; }
  .step { display: block; text-decoration: none; color: #e6edf3; background: #0c121e; border: 1px solid #24344f; border-radius: 10px; padding: 12px 14px; transition: border-color .15s; }
  .step:hover { border-color: #5ad2ff; }
  .step-t { font-size: 13px; font-weight: 700; color: #5ad2ff; margin-bottom: 3px; }
  .step-d { font-size: 12px; color: #8b949e; }
  .hero-links { display: flex; flex-wrap: wrap; gap: 14px; font-size: 12px; align-items: center; }
  .hero-links a { color: #8b949e; text-decoration: none; }
  .hero-links a:hover { color: #5ad2ff; }
  .faucet-pill { background: #14532d !important; border: 1px solid #22c55e; color: #86efac !important; font-weight: 700; padding: 5px 12px; border-radius: 999px; transition: background .15s, border-color .15s; }
  .faucet-pill:hover { background: #166534 !important; border-color: #4ade80; color: #fff !important; }
  .hdr-ctas { margin-left: auto; display: flex; gap: 8px; flex-wrap: wrap; align-items: center; }
  .btn-faucet { font-size: 13px; background: #15803d; border: 1px solid #22c55e; color: #fff; text-decoration: none; padding: 7px 13px; border-radius: 8px; font-weight: 700; }
  .btn-faucet:hover { background: #16a34a; }
  .prog-wrap { background: #141b29; border: 1px solid #243047; border-radius: 10px; padding: 11px 14px; margin-bottom: 16px; }
  .prog-bar { height: 8px; background: #0b0f17; border-radius: 999px; overflow: hidden; margin-top: 7px; }
  .prog-fill { height: 100%; background: linear-gradient(90deg, #5ad2ff, #56d364); border-radius: 999px; }
  .cmd-box { display: flex; gap: 8px; align-items: center; background: #0b0f17; border: 1px solid #243047; border-radius: 8px; padding: 9px 12px; margin-top: 8px; }
  .cmd-box code { flex: 1; font-size: 12px; color: #7ce8ff; overflow-x: auto; white-space: nowrap; }
  .copy-btn { background: #212b3d; color: #e6edf3; border: 1px solid #303d55; border-radius: 6px; padding: 3px 8px; font-size: 11px; cursor: pointer; margin-left: 6px; }
  .copy-btn:hover { border-color: #5ad2ff; }
  .footer { margin-top: 24px; padding-top: 16px; border-top: 1px solid #1e2738; font-size: 12px; color: #8b949e; display: flex; flex-direction: column; gap: 8px; }
  .footer-links { display: flex; flex-wrap: wrap; gap: 14px; }
  .footer-links a { color: #5ad2ff; text-decoration: none; }
  .footer-links a:hover { text-decoration: underline; }
  @keyframes pulseDot { 0%, 100% { opacity: 1; box-shadow: 0 0 0 0 rgba(86,211,100,.6); } 50% { opacity: .85; box-shadow: 0 0 0 5px rgba(86,211,100,0); } }
  .heroes-panel { background: linear-gradient(135deg, #0d1d2b 0%, #10192b 55%, #0d1e21 100%); border: 1px solid #235347; border-radius: 14px; padding: 16px 18px; margin-bottom: 16px; }
  .heroes-head { display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 10px; margin-bottom: 12px; }
  .heroes-title { font-size: 15px; font-weight: 700; color: #e6edf3; display: flex; align-items: center; gap: 8px; }
  .heroes-count { font-size: 11px; font-weight: 700; padding: 2px 9px; border-radius: 999px; background: #14532d; border: 1px solid #22c55e; color: #86efac; }
  .hero-grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(260px, 1fr)); gap: 10px; margin-bottom: 12px; }
  .hero-node { background: #0c1422; border: 1px solid #22354f; border-radius: 12px; padding: 13px 14px; display: flex; flex-direction: column; gap: 7px; transition: border-color .15s, transform .15s; }
  .hero-node:hover { border-color: #22c55e; transform: translateY(-1px); }
  .hero-node-top { display: flex; justify-content: space-between; align-items: center; gap: 8px; }
  .live-badge { display: inline-flex; align-items: center; gap: 6px; font-size: 11px; font-weight: 700; color: #56d364; }
  .live-dot { width: 8px; height: 8px; border-radius: 50%; background: #56d364; animation: pulseDot 2s infinite; display: inline-block; }
  .off-badge { display: inline-flex; align-items: center; gap: 6px; font-size: 11px; font-weight: 700; color: #e3b341; }
  .off-dot { width: 8px; height: 8px; border-radius: 50%; background: #e3b341; display: inline-block; }
  .role-pill { font-size: 10px; font-weight: 600; padding: 2px 8px; border-radius: 999px; background: #192844; border: 1px solid #2c4a7a; color: #7ce8ff; }
  .hero-op { font-size: 14px; font-weight: 700; color: #e6edf3; }
  .hero-op a { color: #5ad2ff; text-decoration: none; }
  .hero-op a:hover { text-decoration: underline; }
  .hero-meta { font-size: 11px; color: #8b949e; display: flex; gap: 10px; flex-wrap: wrap; }
  .hero-addr { display: flex; align-items: center; justify-content: space-between; gap: 6px; background: #080d17; border: 1px solid #1e2d45; border-radius: 8px; padding: 6px 8px; font-family: ui-monospace, monospace; font-size: 11px; color: #c9d1d9; }
  .hero-cta-slot { background: rgba(20, 83, 45, 0.14); border: 1px dashed #22c55e; border-radius: 12px; padding: 14px; display: flex; flex-direction: column; justify-content: center; align-items: center; text-align: center; gap: 6px; min-height: 118px; }
  .hero-cta-slot b { color: #86efac; font-size: 13px; }
  .hero-cta-slot span { color: #9fb1c9; font-size: 11px; line-height: 1.4; }
</style>
</head>
<body>
<div class="wrap">
  <h1><img src="/logo.svg" alt="QCR" style="width:34px;height:34px;border-radius:8px;" />QuantaCore (QCR) Block Explorer <span class="hdr-ctas"><a class="btn-faucet" href="/faucet">Claim 10 Free QCR &rarr;</a><a href="/wallet" style="font-size:13px;background:#1f6feb;color:#fff;text-decoration:none;padding:7px 13px;border-radius:8px;">Open Mobile Wallet &rarr;</a></span></h1>
  <div class="sub">Post-Quantum UTXO Ledger &bull; ML-DSA-65 (FIPS 204) &bull; SLH-DSA (FIPS 205) &bull; X25519 + ML-KEM-768 &bull; Argon2id PoW</div>

  <div class="hero">
    <div class="hero-title">What is QuantaCore (QCR)?</div>
    <p class="hero-desc">An open-source, pure-Rust cryptocurrency built from Block #0 with NIST-standardized post-quantum security and fair CPU mining. No accounts, no signup, no premine &mdash; your keys stay on your device.</p>
    <div class="badges">
      <span class="badge">Zero Premine</span>
      <span class="badge">Quantum-Safe (FIPS 204 / 205)</span>
      <span class="badge">60s Blocks</span>
      <span class="badge">CPU-Friendly (Argon2id)</span>
      <span class="badge">Pure Rust</span>
    </div>
    <div class="steps">
      <a class="step" href="https://github.com/vinodsinghmylifeview-png/quantacore/releases/latest" target="_blank" rel="noopener">
        <div class="step-t">1. Download Win / Android App &rarr;</div>
        <div class="step-d">Desktop GUI miner (Win64) &amp; native Android Wallet + Pool Miner APK</div>
      </a>
      <a class="step" href="/wallet">
        <div class="step-t">2. Open Mobile Wallet &rarr;</div>
        <div class="step-d">Non-custodial WASM wallet with 24-word seed &amp; QR send/receive</div>
      </a>
      <a class="step" href="https://pool.quantacore.live" target="_blank" rel="noopener">
        <div class="step-t">3. Start Pool Mining &rarr;</div>
        <div class="step-d">Combine PC &amp; mobile hashrate for proportional QCR share rewards</div>
      </a>
    </div>
    <div class="hero-links">
      <a class="faucet-pill" href="/faucet">Try Free Faucet (10 QCR) &rarr;</a>
      <a href="https://x.com/QuantaCore_QCR" target="_blank" rel="noopener">X (@QuantaCore_QCR)</a>
      <a href="https://t.me/quantacore_qcr" target="_blank" rel="noopener">Telegram</a>
      <a href="https://github.com/vinodsinghmylifeview-png/quantacore" target="_blank" rel="noopener">GitHub</a>
      <a href="https://bitcointalk.org/index.php?topic=5604744" target="_blank" rel="noopener">BitcoinTalk [ANN]</a>
      <a href="https://github.com/vinodsinghmylifeview-png/quantacore/blob/main/WHITEPAPER.md" target="_blank" rel="noopener">Whitepaper</a>
      <a href="https://github.com/vinodsinghmylifeview-png/quantacore/blob/main/SPEC.md" target="_blank" rel="noopener">Protocol Spec</a>
      <a href="https://github.com/vinodsinghmylifeview-png/quantacore/blob/main/SECURITY_AUDIT.md" target="_blank" rel="noopener">Security Audit</a>
    </div>
  </div>

  <div class="cards">
    <div class="card"><div class="k">Network</div><div class="v" id="net">-</div></div>
    <div class="card"><div class="k">Height</div><div class="v" id="height">-</div></div>
    <div class="card"><div class="k">Avg Block Time</div><div class="v" id="avgtime">-</div></div>
    <div class="card"><div class="k">Est. Hashrate</div><div class="v" id="hps">-</div></div>
    <div class="card"><div class="k">Next Retarget</div><div class="v" id="retarget">-</div></div>
    <div class="card"><div class="k">Mempool / UTXOs</div><div class="v" id="memutxo">-</div></div>
    <div class="card" style="cursor:pointer" onclick="showPeers()"><div class="k">Network Nodes</div><div class="v" id="nodes">-</div></div>
    <div class="card"><div class="k">Issued Supply</div><div class="v" id="supply">-</div></div>
  </div>

  <div class="prog-wrap">
    <div style="display:flex;justify-content:space-between;font-size:12px;flex-wrap:wrap;gap:6px;" class="mono">
      <span id="supText">Supply: - / 10,000,000,000 QCR</span>
      <span id="halvText" style="color:#5ad2ff;">Next Halving: Block #2,000,000</span>
    </div>
    <div class="prog-bar"><div class="prog-fill" id="supFill" style="width:0.2%"></div></div>
  </div>

  <div class="search">
    <input id="qInput" placeholder="Search qcr1... address, TxID, block hash, or block height (#63)" onkeydown="if(event.key==='Enter')doSearch()" />
    <button onclick="doSearch()">Search</button>
    <button class="sec" onclick="clearSearch()">Clear</button>
  </div>
  <div id="searchResult" class="card" style="display:none;margin-bottom:16px;"></div>

  <div class="heroes-panel" id="nodeHeroes">
    <div class="heroes-head">
      <div>
        <div class="heroes-title">
          &#128737;&#65039; Volunteer Node Heroes
          <span class="heroes-count" id="heroOnlineBadge">1 ONLINE</span>
        </div>
        <div style="font-size:12px;color:#9fb1c9;margin-top:2px;">Independent operators decentralizing QuantaCore &mdash; live TCP-verified every 60s.</div>
      </div>
      <div style="display:flex;gap:8px;flex-wrap:wrap;">
        <a href="https://t.me/quantacore_qcr" target="_blank" rel="noopener" style="font-size:12px;background:#15803d;border:1px solid #22c55e;color:#fff;text-decoration:none;padding:6px 12px;border-radius:8px;font-weight:700;">+ Submit Node (Telegram)</a>
        <a href="https://github.com/vinodsinghmylifeview-png/quantacore/blob/main/nodes/heroes.json" target="_blank" rel="noopener" style="font-size:12px;background:#212b3d;border:1px solid #303d55;color:#e6edf3;text-decoration:none;padding:6px 12px;border-radius:8px;font-weight:600;">GitHub PR &rarr;</a>
      </div>
    </div>
    <div class="hero-grid" id="heroGrid">
      <div class="hero-node"><span class="mono" style="color:#8b949e;">Loading node heroes...</span></div>
    </div>
    <div class="cmd-box" style="margin-top:0;">
      <span style="font-size:11px;color:#86efac;font-weight:700;white-space:nowrap;">1-CMD SEED NODE:</span>
      <code id="seedCmd">curl -fsSL https://raw.githubusercontent.com/vinodsinghmylifeview-png/quantacore/main/scripts/install-seed-node.sh | sudo bash</code>
      <button class="copy-btn" onclick="copyVal(document.getElementById('seedCmd').textContent, this)">Copy</button>
    </div>
  </div>

  <div class="charts">
    <div class="card">
      <div class="k">Block Time History (last 60 blocks &bull; target 60s)</div>
      <div id="btChart"><span class="mono" style="color:#8b949e;">Loading chart...</span></div>
    </div>
    <div class="card">
      <div class="k">Estimated Hashrate (10-Block Rolling Avg &bull; H/s)</div>
      <div id="hrChart"><span class="mono" style="color:#8b949e;">Loading chart...</span></div>
    </div>
  </div>

  <div class="grid2">
    <div>
      <h3 class="section-title">Blocks (click any row for transaction details)</h3>
      <div class="table-wrap">
        <table>
          <thead><tr><th>Height</th><th>Txs</th><th>Bits</th><th>Hash</th></tr></thead>
          <tbody id="blocks"><tr><td colspan="4">Loading blocks...</td></tr></tbody>
        </table>
      </div>
      <div class="pager">
        <button class="sec" id="prevBtn" onclick="page(-1)">&larr; Newer</button>
        <span id="pageInfo">Page 1</span>
        <button class="sec" id="nextBtn" onclick="page(1)">Older &rarr;</button>
      </div>
    </div>

    <div>
      <h3 class="section-title">Top Miners Leaderboard</h3>
      <div class="table-wrap side-scroll">
        <table>
          <thead><tr><th>#</th><th>Miner</th><th>Blocks</th><th>Share</th></tr></thead>
          <tbody id="miners"><tr><td colspan="4">Loading...</td></tr></tbody>
        </table>
      </div>

      <h3 class="section-title" style="margin-top:16px;">Rich List (Top Holders)</h3>
      <div class="table-wrap side-scroll">
        <table>
          <thead><tr><th>#</th><th>Address</th><th>Balance (QCR)</th><th>Share</th></tr></thead>
          <tbody id="richlist"><tr><td colspan="4">Loading...</td></tr></tbody>
        </table>
      </div>
    </div>
  </div>

  <div class="footer">
    <div class="footer-links">
      <a href="https://x.com/QuantaCore_QCR" target="_blank" rel="noopener">X (@QuantaCore_QCR)</a>
      <a href="https://t.me/quantacore_qcr" target="_blank" rel="noopener">Telegram Community</a>
      <a href="https://github.com/vinodsinghmylifeview-png/quantacore" target="_blank" rel="noopener">GitHub</a>
      <a href="https://bitcointalk.org/index.php?topic=5604744" target="_blank" rel="noopener">BitcoinTalk [ANN]</a>
      <a href="https://pool.quantacore.live" target="_blank" rel="noopener">Mining Pool</a>
      <a href="/wallet">Mobile Wallet</a>
    </div>
    <div class="mono" style="word-break:break-all;">
      Official Seed: 157.20.183.142:9333 &bull; Genesis: a69abe1ebd0b132cfcb0d8c50624297eff86be38c6280015605f23f386aa3b14
    </div>
  </div>
</div>
<script>
let offset = 0; const limit = 20; let totalBlocks = 0;

function short(s, n=14) { return s && s.length > n ? s.slice(0, n) + '...' : s; }

function copyVal(text, btn) {
  if (navigator.clipboard) {
    navigator.clipboard.writeText(text).then(() => {
      if (btn) { const old = btn.textContent; btn.textContent = 'Copied!'; setTimeout(() => btn.textContent = old, 1200); }
    });
  }
}

function setQueryParam(param, value) {
  const next = value ? `/?${param}=${encodeURIComponent(value)}` : '/';
  if (window.location.pathname + window.location.search !== next) {
    history.replaceState(null, '', next);
  }
}

function shareUrl(param, value) {
  return `${window.location.origin}/?${param}=${encodeURIComponent(value)}`;
}

function shareOnX(text, url) {
  window.open('https://twitter.com/intent/tweet?text=' + encodeURIComponent(text) + '&url=' + encodeURIComponent(url), '_blank', 'noopener');
}

function renderSvgLine(points, key, color, refLine) {
  if (!points || points.length < 2) return '<span class="mono" style="color:#8b949e;">Not enough blocks</span>';
  const W = 500, H = 110, pad = 6;
  const vals = points.map(p => Number(p[key] || 0));
  const maxV = Math.max(...vals, refLine || 0, 1);
  const coords = vals.map((v, i) => {
    const x = pad + (i / (vals.length - 1)) * (W - pad * 2);
    const y = H - pad - (v / maxV) * (H - pad * 2);
    return `${x.toFixed(1)},${y.toFixed(1)}`;
  }).join(' ');
  const refSvg = refLine ? `<line x1="${pad}" x2="${W - pad}" y1="${(H - pad - (refLine / maxV) * (H - pad * 2)).toFixed(1)}" y2="${(H - pad - (refLine / maxV) * (H - pad * 2)).toFixed(1)}" stroke="#e3b341" stroke-dasharray="4,4" stroke-width="1" opacity="0.7" />` : '';
  const last = vals[vals.length - 1];
  const minH = points[0].height, maxH = points[points.length - 1].height;
  return `<svg class="chart" viewBox="0 0 ${W} ${H}" preserveAspectRatio="none">${refSvg}<polyline fill="none" stroke="${color}" stroke-width="2" points="${coords}" /></svg>
    <div style="display:flex;justify-content:space-between;font-size:11px;color:#8b949e;" class="mono"><span>#${minH}</span><span>max: ${maxV.toFixed(1)} | latest: ${last.toFixed(1)}</span><span>#${maxH}</span></div>`;
}

async function refresh() {
  try {
    const [st, blks, mns, prs, rl, ch] = await Promise.all([
      fetch('/api/status').then(r => r.json()),
      fetch(`/api/blocks?limit=${limit}&offset=${offset}`).then(r => r.json()),
      fetch('/api/miners').then(r => r.json()),
      fetch('/api/peers').then(r => r.json()).catch(() => ({ node_count: 1, peers: [] })),
      fetch('/api/richlist').then(r => r.json()).catch(() => []),
      fetch('/api/charts?points=60').then(r => r.json()).catch(() => ({ points: [] }))
    ]);
    document.getElementById('net').textContent = st.network;
    document.getElementById('height').textContent = st.height;
    document.getElementById('avgtime').textContent = st.avg_block_time_secs + 's';
    document.getElementById('hps').textContent = st.est_hashrate_hps + ' H/s';
    document.getElementById('retarget').textContent = st.next_retarget_in + ' blk';
    document.getElementById('memutxo').textContent = st.mempool_len + ' / ' + st.utxo_count;
    document.getElementById('nodes').textContent = (prs.node_count ?? '-') + ' node(s)';
    const issuedNum = Number(st.total_issued_qcr || 0);
    const maxNum = Number(st.max_supply_qcr || 10000000000);
    const pct = Math.min(100, (issuedNum / maxNum) * 100);
    document.getElementById('supply').textContent = Math.floor(issuedNum).toLocaleString() + ' QCR';
    document.getElementById('supText').textContent = `Supply: ${Math.floor(issuedNum).toLocaleString()} / 10,000,000,000 QCR (${pct.toFixed(3)}%)`;
    const nextHalv = (Math.floor(Number(st.height || 0) / 2000000) + 1) * 2000000;
    const halvLeft = Math.max(0, nextHalv - Number(st.height || 0));
    document.getElementById('halvText').textContent = `Next Halving: #${nextHalv.toLocaleString()} (${halvLeft.toLocaleString()} blocks left)`;
    document.getElementById('supFill').style.width = Math.max(0.4, pct).toFixed(3) + '%';
    document.getElementById('btChart').innerHTML = renderSvgLine(ch.points || [], 'block_time_secs', '#5ad2ff', ch.target_block_time_secs || 60);
    document.getElementById('hrChart').innerHTML = renderSvgLine(ch.points || [], 'est_hps', '#56d364', 0);
    totalBlocks = blks.total || 0;
    document.getElementById('blocks').innerHTML = (blks.blocks || []).map(b =>
      `<tr style="cursor:pointer" onclick="showBlock(${b.height})"><td>#${b.height}</td><td>${b.tx_count}</td><td>${b.bits}</td><td style="word-break:break-all;">${b.hash}</td></tr>`
    ).join('');
    document.getElementById('pageInfo').textContent = `Showing ${offset+1}-${Math.min(offset+limit,totalBlocks)} of ${totalBlocks}`;
    document.getElementById('prevBtn').disabled = offset <= 0;
    document.getElementById('nextBtn').disabled = offset + limit >= totalBlocks;

    document.getElementById('miners').innerHTML = mns.length ? mns.map((m, i) =>
      `<tr style="cursor:pointer" onclick="document.getElementById('qInput').value='${m.address}';doSearch()"><td>${i+1}</td><td style="word-break:break-all;">${m.address}</td><td>${m.blocks}</td><td>${m.share_pct}%</td></tr>`
    ).join('') : '<tr><td colspan="4">No mined blocks yet</td></tr>';

    document.getElementById('richlist').innerHTML = rl.length ? rl.map((h, i) =>
      `<tr style="cursor:pointer" onclick="document.getElementById('qInput').value='${h.address}';doSearch()"><td>${i+1}</td><td style="word-break:break-all;">${h.address}</td><td>${h.balance_qcr.split('.')[0]}</td><td>${h.share_pct}%</td></tr>`
    ).join('') : '<tr><td colspan="4">No holders yet</td></tr>';
  } catch (e) { console.error(e); }
}

function page(dir) {
  offset = Math.max(0, offset + dir * limit);
  refresh();
}
function clearSearch() {
  document.getElementById('qInput').value = '';
  document.getElementById('searchResult').style.display = 'none';
  setQueryParam(null, '');
}

function fmtTime(ts) {
  if (!ts) return '-';
  const d = new Date(ts * 1000);
  return d.toLocaleString() + ' (UTC: ' + d.toISOString().replace('T', ' ').slice(0, 19) + ')';
}

function renderBlockBox(b) {
  const blkUrl = shareUrl('block', b.height);
  const blkText = `QuantaCore (QCR) Block #${b.height} confirmed (${b.confirmations} conf) • Post-Quantum ML-DSA-65 ledger`;
  const txHtml = b.transactions.map(t => {
    const outs = t.outputs.map(o => `${o.amount_qcr} QCR &rarr; <a href="/?addr=${encodeURIComponent(o.address)}" style="color:#5ad2ff;text-decoration:none;" onclick="event.preventDefault();document.getElementById('qInput').value='${o.address}';doSearch()">${o.address}</a> <button class="copy-btn" onclick="copyVal('${o.address}', this)">Copy</button>`).join('<br/>');
    return `<div style="margin-top:8px;padding-top:8px;border-top:1px solid #243047;" class="mono">
      <b>${t.is_coinbase ? 'Coinbase Reward' : 'Transfer (' + t.algo + ')'}</b><br/>
      TxID: ${t.txid} <button class="copy-btn" onclick="copyVal('${t.txid}', this)">Copy</button> <button class="copy-btn" onclick="copyVal(shareUrl('tx','${t.txid}'), this)">Copy Link</button><br/>${outs}</div>`;
  }).join('');
  return `<div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;margin-bottom:4px;">
      <b>Block #${b.height}</b> &mdash; <span class="ok">${b.confirmations} confirmation(s)</span>
      <button class="copy-btn" onclick="copyVal('${blkUrl}', this)">Copy Block Link</button>
      <button class="copy-btn" onclick="shareOnX('${blkText}', '${blkUrl}')">&#120143; Share</button>
    </div>
    <span class="mono" style="color:#8b949e;word-break:break-all;">Mined: ${fmtTime(b.timestamp)}<br/>Hash: ${b.hash} <button class="copy-btn" onclick="copyVal('${b.hash}', this)">Copy</button><br/>Bits: ${b.bits} | Nonce: ${b.nonce}</span>${txHtml}`;
}

async function showPeers() {
  const box = document.getElementById('searchResult');
  const r = await fetch('/api/peers');
  const d = await r.json();
  box.style.display = 'block';
  const rows = (d.peers || []).map(p => {
    const isSeed = (d.seed_nodes || []).includes(p);
    return `<div style="margin-top:4px;" class="mono">&bull; ${p} ${isSeed ? '<span class="ok">(Official Seed)</span>' : '<span style="color:#8b949e;">(Peer Node)</span>'}</div>`;
  }).join('');
  box.innerHTML = `<b>Public Network Nodes (${d.node_count})</b> <span style="color:#8b949e;font-size:12px;">&bull; source: ${d.source}</span><div style="margin-top:6px;">${rows || '<div class="mono">No public peers discovered yet</div>'}</div><div style="margin-top:6px;font-size:11px;color:#8b949e;">Note: Miners behind home/office NAT routers connect outbound and are not listed publicly.</div>`;
  box.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
}

async function showBlock(h) {
  const box = document.getElementById('searchResult');
  const r = await fetch('/api/block/' + h);
  const b = await r.json();
  box.style.display = 'block';
  if (r.ok) {
    setQueryParam('block', h);
    box.innerHTML = renderBlockBox(b);
  } else {
    box.innerHTML = `<span class="err">${b.error}</span>`;
  }
  box.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
}

async function doSearch() {
  const q = document.getElementById('qInput').value.trim();
  const box = document.getElementById('searchResult');
  if (!q) return;
  const r = await fetch('/api/search/' + encodeURIComponent(q));
  const res = await r.json();
  box.style.display = 'block';
  if (!r.ok) { box.innerHTML = `<span class="err">${res.error}</span>`; return; }
  if (res.type === 'block') {
    setQueryParam('block', res.data.height);
    box.innerHTML = renderBlockBox(res.data);
    return;
  }
  if (res.type === 'tx') {
    const t = res.data;
    const txUrl = shareUrl('tx', t.txid);
    const txText = `Verified QuantaCore (QCR) ML-DSA-65 tx in Block #${t.height} (${t.confirmations} conf)`;
    setQueryParam('tx', t.txid);
    const outs = t.outputs.map(o => `${o.amount_qcr} QCR &rarr; <a href="/?addr=${encodeURIComponent(o.address)}" style="color:#5ad2ff;text-decoration:none;" onclick="event.preventDefault();document.getElementById('qInput').value='${o.address}';doSearch()">${o.address}</a>`).join('<br/>');
    box.innerHTML = `<div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">
        <b>${t.is_coinbase ? 'Coinbase Tx' : 'Transfer Tx'}</b> in <a href="/?block=${t.height}" style="color:#5ad2ff;" onclick="event.preventDefault();showBlock(${t.height})">Block #${t.height}</a> &mdash; <span class="ok">${t.confirmations} confirmation(s)</span>
        <button class="copy-btn" onclick="copyVal('${txUrl}', this)">Copy Tx Link</button>
        <button class="copy-btn" onclick="shareOnX('${txText}', '${txUrl}')">&#120143; Share</button>
      </div>
      <div class="mono" style="margin-top:6px;word-break:break-all;">TxID: ${t.txid} <button class="copy-btn" onclick="copyVal('${t.txid}', this)">Copy</button><br/>${outs}</div>`;
    return;
  }
  const a = res.data;
  const addrUrl = shareUrl('addr', a.address);
  const addrText = `Check my quantum-safe QuantaCore (QCR) wallet balance & history (${a.spendable_qcr} QCR spendable)`;
  setQueryParam('addr', a.address);
  const hist = (a.history || []).slice(0, 12).map(h =>
    `<div style="margin-top:4px;word-break:break-all;" class="mono"><a href="/?block=${h.height}" style="color:#5ad2ff;" onclick="event.preventDefault();showBlock(${h.height})">#${h.height}</a> (${h.confirmations} conf) &bull; ${h.is_coinbase ? 'Mined' : 'Received'} <b>+${h.received_qcr} QCR</b> &bull; <a href="/?tx=${encodeURIComponent(h.txid)}" style="color:#8b949e;" onclick="event.preventDefault();document.getElementById('qInput').value='${h.txid}';doSearch()">${short(h.txid, 18)}</a></div>`
  ).join('');
  box.innerHTML = `<div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">
      <b class="ok" style="word-break:break-all;">${a.address}</b>
      <button class="copy-btn" onclick="copyVal('${a.address}', this)">Copy</button>
      <button class="copy-btn" onclick="copyVal('${addrUrl}', this)">Copy Link</button>
      <button class="copy-btn" onclick="shareOnX('${addrText}', '${addrUrl}')">&#120143; Share</button>
    </div>
    <span class="mono">Spendable: <b>${a.spendable_qcr} QCR</b> | Immature: ${a.immature_qcr} QCR | UTXOs: ${a.utxo_count}</span>
    <div style="margin-top:8px;border-top:1px solid #243047;padding-top:6px;"><b>Recent Incoming Activity:</b>${hist || '<div class="mono">No history</div>'}</div>`;
}

(function initFromQuery() {
  const sp = new URLSearchParams(window.location.search);
  const blk = sp.get('block');
  const addr = sp.get('addr');
  const tx = sp.get('tx');
  const q = sp.get('q');
  if (blk) {
    showBlock(blk);
  } else if (addr || tx || q) {
    document.getElementById('qInput').value = (addr || tx || q).trim();
    doSearch();
  }
})();

function escHtml(s) {
  return String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
}

async function refreshHeroes() {
  try {
    const d = await fetch('/api/node-heroes').then(r => r.json());
    const rows = d.heroes || [];
    const online = d.online_count ?? rows.filter(h => h.online).length;
    const badge = document.getElementById('heroOnlineBadge');
    if (badge) badge.textContent = `${online} ONLINE`;
    const cards = rows.map(h => {
      const st = h.online
        ? '<span class="live-badge"><span class="live-dot"></span>ONLINE</span>'
        : '<span class="off-badge"><span class="off-dot"></span>OFFLINE</span>';
      const safeLink = (h.link && h.link.startsWith('https://')) ? h.link : '';
      const op = safeLink
        ? `<a href="${escHtml(safeLink)}" target="_blank" rel="noopener">${escHtml(h.handle)}</a>`
        : escHtml(h.handle);
      return `<div class="hero-node">
        <div class="hero-node-top">${st}<span class="role-pill">${escHtml(h.role || 'Volunteer Seed')}</span></div>
        <div class="hero-op">${op}</div>
        <div class="hero-meta"><span>Country: <b>${escHtml(h.country || '-')}</b></span><span>Since: ${escHtml(h.since || '-')}</span></div>
        <div class="hero-addr"><span style="overflow:hidden;text-overflow:ellipsis;">${escHtml(h.addr)}</span><button class="copy-btn" style="margin:0;flex-shrink:0;" onclick="copyVal('${escHtml(h.addr)}', this)">Copy</button></div>
      </div>`;
    }).join('');
    const cta = `<div class="hero-cta-slot">
      <b>+ Claim Your Node Hero Spot!</b>
      <span>Run a seed node on any Ubuntu VPS (1 vCPU / 1 GB RAM / Port 9333) using the 1-command installer below.</span>
      <a href="https://t.me/quantacore_qcr" target="_blank" rel="noopener" style="font-size:11px;color:#5ad2ff;text-decoration:none;font-weight:700;margin-top:2px;">Submit your IP &amp; handle &rarr;</a>
    </div>`;
    document.getElementById('heroGrid').innerHTML = cards + cta;
  } catch {}
}

refreshHeroes();
setInterval(refreshHeroes, 30000);
refresh();
setInterval(refresh, 3000);
</script>
</body>
</html>"##.to_string()
}

fn handle_node_heroes() -> (u16, &'static str, String) {
    #[derive(serde::Deserialize)]
    struct RawHero {
        handle: String,
        #[serde(default)]
        country: String,
        addr: String,
        #[serde(default)]
        role: String,
        #[serde(default)]
        since: String,
        #[serde(default)]
        link: String,
    }

    static HERO_CACHE: std::sync::OnceLock<Mutex<Option<(Instant, String)>>> =
        std::sync::OnceLock::new();
    let cache = HERO_CACHE.get_or_init(|| Mutex::new(None));
    if let Ok(guard) = cache.lock() {
        if let Some((ts, ref cached_json)) = *guard {
            if ts.elapsed() < Duration::from_secs(60) {
                return (200, "application/json", cached_json.clone());
            }
        }
    }

    let raw_text = ["nodes/heroes.json", "/opt/quantacore/nodes/heroes.json"]
        .iter()
        .find_map(|p| std::fs::read_to_string(p).ok())
        .unwrap_or_else(|| "[]".to_string());
    let entries: Vec<RawHero> = serde_json::from_str(&raw_text).unwrap_or_default();

    let mut out = Vec::new();
    for h in entries.into_iter().take(50) {
        let addr_clean = h.addr.trim().to_string();
        if !crate::p2p::is_public_peer_addr(&addr_clean) {
            continue;
        }
        let online = addr_clean
            .parse::<std::net::SocketAddr>()
            .ok()
            .map(|sa| TcpStream::connect_timeout(&sa, Duration::from_millis(1500)).is_ok())
            .unwrap_or(false);
        let link = if h.link.starts_with("https://") {
            h.link
        } else {
            String::new()
        };
        out.push(serde_json::json!({
            "handle": h.handle,
            "country": h.country,
            "addr": addr_clean,
            "role": if h.role.is_empty() { "Volunteer Seed".to_string() } else { h.role },
            "since": h.since,
            "link": link,
            "online": online
        }));
    }

    let json = serde_json::json!({
        "count": out.len(),
        "online_count": out.iter().filter(|v| v["online"].as_bool().unwrap_or(false)).count(),
        "heroes": out
    })
    .to_string();

    if let Ok(mut guard) = cache.lock() {
        *guard = Some((Instant::now(), json.clone()));
    }
    (200, "application/json", json)
}

#[cfg(test)]
mod tests {
    use super::is_public_peer_addr;

    #[test]
    fn public_peer_filter_excludes_loopback_private_and_tailscale() {
        assert!(!is_public_peer_addr("127.0.0.1:9333"));
        assert!(!is_public_peer_addr("100.107.134.22:9333")); // Tailscale CGNAT 100.64/10
        assert!(!is_public_peer_addr("192.168.1.10:9333"));
        assert!(!is_public_peer_addr("10.0.0.5:9333"));
        assert!(!is_public_peer_addr("172.16.0.1:9333"));
        assert!(!is_public_peer_addr("0.0.0.0:9333"));
        assert!(!is_public_peer_addr("not-an-addr"));
        assert!(is_public_peer_addr("157.20.183.142:9333"));
        assert!(is_public_peer_addr("82.67.175.116:9333"));
    }
}
