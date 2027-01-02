//! Built-in rate-limited HTTP Mini Faucet for QuantaCore (`QCR`).
//!
//! Designed to run behind Caddy at `https://quantacore.live/faucet` using a **dedicated,
//! low-balance faucet wallet** (never the main pool wallet).
//!
//! Protections built in:
//! - 1 claim per `qcr1...` address (permanent, persisted in `faucet_state.json`)
//! - 1 claim per IP per 24 hours (`X-Forwarded-For` trusted only from loopback reverse proxy)
//! - Global daily dispensing cap (default: `250 QCR/day` = 25 claims/day)
//! - HTTP connection limits (`64` total / `16` per IP) + `15s` request deadline (headers & body)
//! - Atomic state writes & mempool rollback if peer broadcast fails

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{IpAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::chain::{unix_now, Blockchain};
use crate::crypto::Address;
use crate::p2p::{broadcast_tx, sync_from_peer};
use crate::params::{format_qcr, parse_qcr, Network, COIN_NAME, COIN_TICKER};
use crate::storage;
use crate::wallet::Wallet;

const FAUCET_STATE_FILE: &str = "faucet_state.json";
const IP_COOLDOWN_SECS: u64 = 24 * 60 * 60; // 24 hours
const MAX_HTTP_CONNS: usize = 64;
const MAX_HTTP_PER_IP: usize = 16;

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct ClaimRecord {
    address: String,
    amount_qcr: String,
    txid: String,
    timestamp: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct FaucetState {
    claimed_addresses: HashMap<String, u64>,
    claimed_ips: HashMap<String, u64>,
    day_key: u64,
    day_dispensed_quanta: u64,
    total_dispensed_quanta: u64,
    total_claims: u64,
    #[serde(default)]
    recent_claims: Vec<ClaimRecord>,
}

impl FaucetState {
    fn rollover_day(&mut self, now: u64) {
        let today = now / 86_400;
        if today > self.day_key {
            self.day_key = today;
            self.day_dispensed_quanta = 0;
        }
    }

    fn remaining_today(&mut self, daily_cap_quanta: u64, now: u64) -> u64 {
        self.rollover_day(now);
        daily_cap_quanta.saturating_sub(self.day_dispensed_quanta)
    }

    fn check_eligible(
        &mut self,
        addr: &str,
        ip: Option<IpAddr>,
        claim_quanta: u64,
        daily_cap_quanta: u64,
        now: u64,
    ) -> Result<(), (u16, String)> {
        self.rollover_day(now);
        if self.day_dispensed_quanta.saturating_add(claim_quanta) > daily_cap_quanta {
            return Err((
                429,
                "Daily faucet limit reached. Please try again tomorrow (UTC).".to_string(),
            ));
        }
        if self.claimed_addresses.contains_key(addr) {
            return Err((
                429,
                "This qcr1... address has already claimed the welcome QCR.".to_string(),
            ));
        }
        if let Some(client_ip) = ip {
            let ip_key = client_ip.to_string();
            if let Some(&last_ts) = self.claimed_ips.get(&ip_key) {
                let elapsed = now.saturating_sub(last_ts);
                if elapsed < IP_COOLDOWN_SECS {
                    let wait_mins = ((IP_COOLDOWN_SECS - elapsed) + 59) / 60;
                    return Err((
                        429,
                        format!("This IP already claimed today. Try again in ~{wait_mins} min."),
                    ));
                }
            }
        }
        Ok(())
    }

    fn record_claim(&mut self, addr: &str, ip: Option<IpAddr>, claim_quanta: u64, txid: &str, now: u64) {
        self.rollover_day(now);
        self.claimed_addresses.insert(addr.to_string(), now);
        if let Some(client_ip) = ip {
            self.claimed_ips.insert(client_ip.to_string(), now);
        }
        self.day_dispensed_quanta = self.day_dispensed_quanta.saturating_add(claim_quanta);
        self.total_dispensed_quanta = self.total_dispensed_quanta.saturating_add(claim_quanta);
        self.total_claims = self.total_claims.saturating_add(1);
        self.recent_claims.insert(
            0,
            ClaimRecord {
                address: addr.to_string(),
                amount_qcr: format_qcr(claim_quanta),
                txid: txid.to_string(),
                timestamp: now,
            },
        );
        if self.recent_claims.len() > 20 {
            self.recent_claims.pop();
        }
    }
}

struct FaucetRuntime {
    network: Network,
    peer_addr: String,
    data_dir: PathBuf,
    wallet: Wallet,
    chain: Blockchain,
    state: FaucetState,
    claim_quanta: u64,
    daily_cap_quanta: u64,
    fee_quanta: u64,
}

impl FaucetRuntime {
    fn save_state(&self) -> std::io::Result<()> {
        let path = self.data_dir.join(FAUCET_STATE_FILE);
        let json = serde_json::to_string_pretty(&self.state)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        let tmp = path.with_extension("tmp");
        std::fs::write(&tmp, json)?;
        std::fs::rename(&tmp, &path)?;
        Ok(())
    }

    fn sync_chain(&mut self) {
        if let Err(e) = sync_from_peer(&mut self.chain, &self.peer_addr) {
            eprintln!("Faucet sync warning from {}: {e}", self.peer_addr);
        }
        let _ = self.chain.refresh_mempool();
    }

    fn claim(&mut self, raw_addr: &str, client_ip: Option<IpAddr>) -> (u16, String) {
        let to_addr = match Address::decode(raw_addr.trim()) {
            Ok(a) => a,
            Err(e) => {
                return (
                    400,
                    serde_json::json!({ "ok": false, "error": format!("Invalid qcr1 address: {e}") })
                        .to_string(),
                )
            }
        };
        let to_str = to_addr.encode();
        if to_str == self.wallet.address().encode() {
            return (
                400,
                serde_json::json!({ "ok": false, "error": "Cannot claim to faucet address." })
                    .to_string(),
            );
        }

        let now = unix_now();
        if let Err((code, msg)) = self.state.check_eligible(
            &to_str,
            client_ip,
            self.claim_quanta,
            self.daily_cap_quanta,
            now,
        ) {
            return (
                code,
                serde_json::json!({ "ok": false, "error": msg }).to_string(),
            );
        }

        // Reserve & persist claim BEFORE creating/broadcasting the tx so a restart or
        // disk-full condition can never cause double-dispensing.
        let prev_state = self.state.clone();
        self.state
            .record_claim(&to_str, client_ip, self.claim_quanta, "pending", now);
        if let Err(e) = self.save_state() {
            self.state = prev_state;
            return (
                500,
                serde_json::json!({
                    "ok": false,
                    "error": format!("Faucet state save failed — no coins sent ({e})")
                })
                .to_string(),
            );
        }

        let _ = self.chain.refresh_mempool();
        let txid = match self.chain.create_and_submit_tx(
            &self.wallet,
            to_addr,
            self.claim_quanta,
            self.fee_quanta,
        ) {
            Ok(id) => id,
            Err(e) => {
                self.state = prev_state;
                let _ = self.save_state();
                return (
                    503,
                    serde_json::json!({
                        "ok": false,
                        "error": format!("Faucet busy or confirming previous tx — please retry in ~60s ({e})")
                    })
                    .to_string(),
                )
            }
        };

        let tx_opt = self
            .chain
            .mempool
            .iter()
            .find(|t| t.txid() == txid)
            .cloned();
        let broadcast_ok = if let Some(tx) = tx_opt {
            broadcast_tx(&[self.peer_addr.clone()], self.network, &tx)
                .iter()
                .any(|(_, r)| r.is_ok())
        } else {
            false
        };

        if !broadcast_ok {
            // Roll back local mempool entry on disk & memory AND revert reserved claim.
            self.chain.mempool.retain(|t| t.txid() != txid);
            let _ = storage::remove_mempool_tx(&self.chain.data_dir, &txid);
            self.state = prev_state;
            let _ = self.save_state();
            return (
                502,
                serde_json::json!({
                    "ok": false,
                    "error": "Failed to broadcast faucet transaction to node. Please retry shortly."
                })
                .to_string(),
            );
        }

        let txid_hex = hex::encode(txid);
        if let Some(rec) = self.state.recent_claims.first_mut() {
            if rec.address == to_str && rec.txid == "pending" {
                rec.txid = txid_hex.clone();
            }
        }
        let _ = self.save_state();

        let remaining = self.state.remaining_today(self.daily_cap_quanta, now);
        (
            200,
            serde_json::json!({
                "ok": true,
                "address": to_str,
                "amount_qcr": format_qcr(self.claim_quanta),
                "txid": txid_hex,
                "remaining_today_qcr": format_qcr(remaining)
            })
            .to_string(),
        )
    }
}

/// Runs the built-in rate-limited HTTP faucet server (`quantacore faucet`).
pub fn run_faucet(
    data_dir: &Path,
    bind_addr: &str,
    peer_addr: &str,
    wallet_path: &Path,
    password: &str,
    network: Network,
    claim_qcr: &str,
    daily_cap_qcr: &str,
    fee_qcr: &str,
) -> std::io::Result<()> {
    let claim_quanta = parse_qcr(claim_qcr).map_err(|e| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("invalid claim_qcr: {e}"),
        )
    })?;
    let daily_cap_quanta = parse_qcr(daily_cap_qcr).map_err(|e| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("invalid daily_cap_qcr: {e}"),
        )
    })?;
    let fee_quanta = parse_qcr(fee_qcr).map_err(|e| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("invalid fee_qcr: {e}"),
        )
    })?;

    let wallet = Wallet::load_encrypted(wallet_path, password).map_err(|e| {
        std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!("failed to unlock faucet wallet: {e}"),
        )
    })?;

    std::fs::create_dir_all(data_dir)?;
    let mut chain = match Blockchain::load(data_dir, Some(network)) {
        Ok(c) => c,
        Err(_) => Blockchain::init(data_dir, network)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e.to_string()))?,
    };
    let _ = sync_from_peer(&mut chain, peer_addr);

    let state_path = data_dir.join(FAUCET_STATE_FILE);
    let state: FaucetState = if !state_path.exists() {
        FaucetState::default()
    } else {
        let raw = std::fs::read_to_string(&state_path).map_err(|e| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("failed to read {FAUCET_STATE_FILE}: {e}"),
            )
        })?;
        serde_json::from_str(&raw).map_err(|e| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("corrupt {FAUCET_STATE_FILE} (refusing to reset claim history): {e}"),
            )
        })?
    };

    let faucet_addr = wallet.address().encode();
    let rt = Arc::new(Mutex::new(FaucetRuntime {
        network,
        peer_addr: peer_addr.to_string(),
        data_dir: data_dir.to_path_buf(),
        wallet,
        chain,
        state,
        claim_quanta,
        daily_cap_quanta,
        fee_quanta,
    }));

    // Background sync loop every 5 seconds keeps faucet UTXOs fresh.
    let bg = Arc::clone(&rt);
    std::thread::spawn(move || loop {
        std::thread::sleep(Duration::from_secs(5));
        if let Ok(mut guard) = bg.lock() {
            guard.sync_chain();
        }
    });

    let listener = TcpListener::bind(bind_addr)?;
    println!("{COIN_NAME} ({COIN_TICKER}) Mini Faucet listening at http://{bind_addr}/faucet");
    println!("  Network       : {network}");
    println!("  Sync Peer     : {peer_addr}");
    println!("  Faucet Addr   : {faucet_addr}");
    println!("  Claim Amount  : {} QCR", format_qcr(claim_quanta));
    println!("  Daily Cap     : {} QCR", format_qcr(daily_cap_quanta));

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
            let shared = Arc::clone(&rt);
            let total_clone = Arc::clone(&active_total);
            let per_ip_clone = Arc::clone(&active_per_ip);
            std::thread::spawn(move || {
                let _ = handle_faucet_http(stream, shared);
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

fn read_http(
    stream: &mut TcpStream,
) -> std::io::Result<(String, String, Vec<u8>, Option<IpAddr>)> {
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
        .min(16 * 1024);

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

fn handle_faucet_http(mut stream: TcpStream, rt: Arc<Mutex<FaucetRuntime>>) -> std::io::Result<()> {
    let peer_ip = stream.peer_addr().ok().map(|a| a.ip());
    let (method, path, req_body, forwarded_ip) = read_http(&mut stream)?;
    if path.is_empty() {
        return Ok(());
    }
    let client_ip = if peer_ip.map(|ip| ip.is_loopback()).unwrap_or(false) {
        forwarded_ip.or(peer_ip)
    } else {
        peer_ip
    };

    if method.eq_ignore_ascii_case("OPTIONS") {
        let resp = "HTTP/1.1 204 No Content\r\nAccess-Control-Allow-Origin: *\r\nAccess-Control-Allow-Methods: GET, POST, OPTIONS\r\nAccess-Control-Allow-Headers: Content-Type\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        stream.write_all(resp.as_bytes())?;
        return stream.flush();
    }

    let route = path.split('?').next().unwrap_or(&path);
    let (status, ct, body): (u16, &'static str, Vec<u8>) = match route {
        "/" | "/faucet" | "/faucet/" | "/faucet/index.html" => (
            200,
            "text/html; charset=utf-8",
            render_faucet_html().into_bytes(),
        ),
        "/faucet/api/status" | "/api/faucet/status" => {
            let mut guard = rt.lock().unwrap();
            let now = unix_now();
            let daily_cap = guard.daily_cap_quanta;
            let remaining = guard.state.remaining_today(daily_cap, now);
            let bal = guard.chain.balance_of(&guard.wallet.address());
            let json = serde_json::json!({
                "version": "0.15.3",
                "network": guard.network.name(),
                "height": guard.chain.height(),
                "faucet_address": guard.wallet.address().encode(),
                "balance_qcr": format_qcr(bal.spendable),
                "claim_amount_qcr": format_qcr(guard.claim_quanta),
                "daily_cap_qcr": format_qcr(guard.daily_cap_quanta),
                "remaining_today_qcr": format_qcr(remaining),
                "total_claims": guard.state.total_claims,
                "total_dispensed_qcr": format_qcr(guard.state.total_dispensed_quanta),
                "recent_claims": guard.state.recent_claims
            })
            .to_string();
            (200, "application/json", json.into_bytes())
        }
        "/faucet/api/claim" | "/api/faucet/claim" if method.eq_ignore_ascii_case("POST") => {
            #[derive(Deserialize)]
            struct ClaimReq {
                address: String,
            }
            match serde_json::from_slice::<ClaimReq>(&req_body) {
                Ok(req) => {
                    let mut guard = rt.lock().unwrap();
                    let (s, b) = guard.claim(&req.address, client_ip);
                    (s, "application/json", b.into_bytes())
                }
                Err(e) => (
                    400,
                    "application/json",
                    serde_json::json!({ "ok": false, "error": format!("Invalid JSON: {e}") })
                        .to_string()
                        .into_bytes(),
                ),
            }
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
        429 => "Too Many Requests",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        _ => "Internal Server Error",
    };
    let header = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nAccess-Control-Allow-Origin: *\r\nAccess-Control-Allow-Methods: GET, POST, OPTIONS\r\nAccess-Control-Allow-Headers: Content-Type\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(header.as_bytes())?;
    stream.write_all(&body)?;
    stream.flush()
}

fn render_faucet_html() -> String {
    r##"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>QuantaCore (QCR) Free Mini Faucet</title>
<link rel="icon" type="image/svg+xml" href="/logo.svg" />
<style>
  :root { color-scheme: dark; }
  * { box-sizing: border-box; }
  body { margin: 0; font-family: system-ui, -apple-system, Segoe UI, sans-serif; background: #0b0f17; color: #e6edf3; }
  .wrap { max-width: 760px; margin: 0 auto; padding: 20px 14px; }
  h1 { margin: 0 0 6px; color: #5ad2ff; font-size: 24px; display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
  .sub { color: #8b949e; font-size: 13px; margin-bottom: 16px; }
  .cards { display: grid; grid-template-columns: repeat(auto-fit, minmax(140px, 1fr)); gap: 10px; margin-bottom: 14px; }
  .card { background: #141b29; border: 1px solid #243047; border-radius: 12px; padding: 14px; margin-bottom: 14px; }
  .k { color: #8b949e; font-size: 11px; text-transform: uppercase; letter-spacing: .04em; margin-bottom: 4px; }
  .v { font-size: 16px; font-weight: 700; font-family: ui-monospace, monospace; }
  input { width: 100%; background: #0e1420; border: 1px solid #2a3954; color: #e6edf3; border-radius: 8px; padding: 11px 12px; font-family: ui-monospace, monospace; font-size: 13px; }
  button { background: #1f6feb; color: #fff; border: 0; border-radius: 8px; padding: 11px 18px; font-weight: 600; cursor: pointer; margin-top: 10px; }
  button:hover { background: #388bfd; }
  button.sec { background: #212b3d; border: 1px solid #303d55; }
  button:disabled { opacity: 0.5; cursor: default; }
  .ok { color: #56d364; } .err { color: #f85149; } .warn { color: #e3b341; }
  .msg { margin-top: 10px; padding: 10px 12px; border-radius: 8px; font-size: 13px; background: #0e1420; border: 1px solid #243047; word-break: break-all; }
  .table-wrap { width: 100%; overflow-x: auto; }
  table { width: 100%; border-collapse: collapse; font-size: 12px; font-family: ui-monospace, monospace; }
  th, td { text-align: left; padding: 8px; border-bottom: 1px solid #1e2738; white-space: nowrap; }
  th { color: #8b949e; font-family: system-ui, sans-serif; }
  a { color: #5ad2ff; text-decoration: none; }
  a:hover { text-decoration: underline; }
  .nav { display: flex; gap: 12px; flex-wrap: wrap; font-size: 12px; margin-bottom: 14px; }
  .badge { display: inline-block; font-size: 11px; padding: 3px 9px; border-radius: 999px; background: #192844; border: 1px solid #2c4a7a; color: #7ce8ff; margin-left: 6px; }
</style>
</head>
<body>
<div class="wrap">
  <h1><img src="/logo.svg" alt="QCR" style="width:32px;height:32px;border-radius:8px;" />Try QuantaCore (QCR) Free <span class="badge">0 Premine</span></h1>
  <div class="sub">Get <b>10 QCR</b> to test real post-quantum ML-DSA-65 (FIPS 204) transfers &amp; share with friends. Funded from operator's mined rewards.</div>

  <div class="nav">
    <a href="/">&larr; Block Explorer</a>
    <a href="/wallet">Open Mobile Wallet &rarr;</a>
    <a href="https://pool.quantacore.live" target="_blank" rel="noopener">Mining Pool &rarr;</a>
  </div>

  <div class="cards">
    <div class="card" style="margin:0"><div class="k">Faucet Balance</div><div class="v ok" id="fBal">-</div></div>
    <div class="card" style="margin:0"><div class="k">Remaining Today</div><div class="v" id="fRem">-</div></div>
    <div class="card" style="margin:0"><div class="k">Claim Amount</div><div class="v" id="fAmt">10 QCR</div></div>
    <div class="card" style="margin:0"><div class="k">Users Helped</div><div class="v" id="fClaims">-</div></div>
  </div>

  <div class="card">
    <div class="k">Claim Your Welcome 10 QCR</div>
    <p style="font-size:12px;color:#8b949e;margin:4px 0 10px;">1 claim per qcr1... address (lifetime) &bull; 1 claim per IP every 24h &bull; Need a wallet? <a href="/wallet">Create one in 5 seconds &rarr;</a></p>
    <input id="claimAddr" placeholder="Paste your qcr1... wallet address" />
    <div style="display:flex;gap:8px;flex-wrap:wrap;align-items:center;">
      <button id="claimBtn" onclick="doClaim()">Claim 10 QCR Free</button>
      <button id="shareBtn" class="sec" style="display:none;" onclick="shareClaim()">&#120143; Share on X</button>
    </div>
    <div id="claimMsg" class="msg" style="display:none;"></div>
  </div>

  <div class="card">
    <div class="k">Recent Verified Faucet Claims</div>
    <div class="table-wrap">
      <table>
        <thead><tr><th>Address</th><th>Amount</th><th>TxID</th></tr></thead>
        <tbody id="claimRows"><tr><td colspan="3">No claims yet.</td></tr></tbody>
      </table>
    </div>
  </div>
</div>
<script>
let lastTxid = '';
function esc(s) { return String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c])); }

async function refresh() {
  try {
    const d = await fetch('/faucet/api/status').then(r => r.json());
    document.getElementById('fBal').textContent = Math.floor(Number(d.balance_qcr || 0)).toLocaleString() + ' QCR';
    document.getElementById('fRem').textContent = Math.floor(Number(d.remaining_today_qcr || 0)) + ' / ' + Math.floor(Number(d.daily_cap_qcr || 250)) + ' QCR';
    document.getElementById('fAmt').textContent = Number(d.claim_amount_qcr || 10) + ' QCR';
    document.getElementById('fClaims').textContent = d.total_claims || 0;
    const rows = d.recent_claims || [];
    document.getElementById('claimRows').innerHTML = rows.length
      ? rows.map(r => `<tr><td><a href="/?addr=${encodeURIComponent(r.address)}">${esc(r.address)}</a></td><td class="ok">+${esc(r.amount_qcr)}</td><td><a href="/?tx=${encodeURIComponent(r.txid)}">${esc(r.txid)}</a></td></tr>`).join('')
      : '<tr><td colspan="3">No claims yet — be the first!</td></tr>';
  } catch {}
}

window.doClaim = async function() {
  const addr = document.getElementById('claimAddr').value.trim();
  const msg = document.getElementById('claimMsg');
  const btn = document.getElementById('claimBtn');
  const share = document.getElementById('shareBtn');
  share.style.display = 'none';
  if (!addr.startsWith('qcr1')) {
    msg.style.display = 'block';
    msg.className = 'msg err';
    msg.textContent = 'Please enter a valid qcr1... wallet address.';
    return;
  }
  btn.disabled = true;
  msg.style.display = 'block';
  msg.className = 'msg warn';
  msg.textContent = 'Signing & broadcasting your post-quantum ML-DSA-65 transaction...';
  try {
    const r = await fetch('/faucet/api/claim', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ address: addr })
    });
    const out = await r.json();
    if (!r.ok || !out.ok) {
      msg.className = 'msg err';
      msg.textContent = out.error || 'Claim failed.';
      return;
    }
    lastTxid = out.txid;
    msg.className = 'msg ok';
    msg.innerHTML = `Sent <b>${esc(out.amount_qcr)} QCR</b>!<br/>TxID: <a href="/?tx=${encodeURIComponent(out.txid)}">${esc(out.txid)}</a><br/>(Wait ~60s for 1 confirmation, then try sending QCR to a friend!)`;
    share.style.display = 'inline-block';
    refresh();
  } catch (e) {
    msg.className = 'msg err';
    msg.textContent = 'Network error: ' + e.message;
  } finally {
    btn.disabled = false;
  }
};

window.shareClaim = function() {
  if (!lastTxid) return;
  const text = `Just claimed 10 free quantum-safe #QCR (ML-DSA-65) to test instant post-quantum transfers!\nTry it free at https://quantacore.live/faucet`;
  const url = `https://quantacore.live/?tx=${encodeURIComponent(lastTxid)}`;
  window.open('https://twitter.com/intent/tweet?text=' + encodeURIComponent(text) + '&url=' + encodeURIComponent(url), '_blank', 'noopener');
};

refresh();
setInterval(refresh, 8000);
</script>
</body>
</html>"##.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn faucet_enforces_address_ip_and_daily_cap() {
        let mut st = FaucetState::default();
        let ip1: IpAddr = "203.0.113.10".parse().unwrap();
        let ip2: IpAddr = "203.0.113.11".parse().unwrap();
        let claim = 10 * 100_000_000u64;
        let cap = 20 * 100_000_000u64;
        let t0 = 1_800_000_000u64;

        assert!(st.check_eligible("qcr1addr1", Some(ip1), claim, cap, t0).is_ok());
        st.record_claim("qcr1addr1", Some(ip1), claim, "tx1", t0);

        // Same address rejected permanently (even next day)
        assert!(st.check_eligible("qcr1addr1", Some(ip2), claim, cap, t0 + 100).is_err());
        // Same IP rejected within 24h
        assert!(st.check_eligible("qcr1addr2", Some(ip1), claim, cap, t0 + 3600).is_err());
        // Different address + different IP allowed up to daily cap
        assert!(st.check_eligible("qcr1addr2", Some(ip2), claim, cap, t0 + 10).is_ok());
        st.record_claim("qcr1addr2", Some(ip2), claim, "tx2", t0 + 10);
        // Daily cap hit
        assert!(st.check_eligible("qcr1addr3", None, claim, cap, t0 + 20).is_err());
        // Next UTC day resets cap, but claimed address remains permanently blocked
        assert!(st.check_eligible("qcr1addr1", Some(ip2), claim, cap, t0 + 100_000).is_err());
        assert!(st.check_eligible("qcr1addr3", None, claim, cap, t0 + 100_000).is_ok());
    }
}
