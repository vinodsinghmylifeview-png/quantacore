//! Lightweight built-in Web Block Explorer (`HTTP/1.1` + JSON API) with zero extra dependencies.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};

use crate::chain::Blockchain;
use crate::crypto::Address;
use crate::params::{format_qcr, COIN_NAME, COIN_TICKER, MAX_SUPPLY};

/// Runs the QuantaCore Web Block Explorer server at `bind_addr`.
pub fn run_explorer(data_dir: &Path, bind_addr: &str) -> std::io::Result<()> {
    let listener = TcpListener::bind(bind_addr)?;
    let dir = data_dir.to_path_buf();
    println!("QuantaCore Web Block Explorer listening at http://{bind_addr}");
    println!("  Dashboard : http://{bind_addr}/");
    println!("  API       : http://{bind_addr}/api/status | /api/blocks | /api/address/<qcr1...>");

    for incoming in listener.incoming() {
        if let Ok(stream) = incoming {
            let dir_clone = dir.clone();
            std::thread::spawn(move || {
                let _ = handle_http(stream, &dir_clone);
            });
        }
    }
    Ok(())
}

fn handle_http(mut stream: TcpStream, data_dir: &PathBuf) -> std::io::Result<()> {
    let mut buf = [0u8; 4096];
    let n = stream.read(&mut buf)?;
    if n == 0 {
        return Ok(());
    }
    let req = String::from_utf8_lossy(&buf[..n]);
    let first_line = req.lines().next().unwrap_or("");
    let path = first_line.split_whitespace().nth(1).unwrap_or("/");
    let (route, query) = path.split_once('?').unwrap_or((path, ""));

    let (status, content_type, body) = match route {
        "/" | "/index.html" => (200, "text/html; charset=utf-8", render_index_html()),
        "/api/status" => handle_status(data_dir),
        "/api/blocks" => handle_blocks(data_dir, query),
        _ if route.starts_with("/api/address/") => {
            let addr_str = &route["/api/address/".len()..];
            handle_address(data_dir, addr_str)
        }
        _ => (
            404,
            "application/json",
            r#"{"error":"not found"}"#.to_string(),
        ),
    };

    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        404 => "Not Found",
        _ => "Internal Server Error",
    };
    let response = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nAccess-Control-Allow-Origin: *\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(response.as_bytes())?;
    stream.flush()
}

fn handle_status(data_dir: &Path) -> (u16, &'static str, String) {
    match Blockchain::load(data_dir, None) {
        Ok(chain) => {
            let json = serde_json::json!({
                "coin": COIN_NAME,
                "ticker": COIN_TICKER,
                "network": chain.network.name(),
                "height": chain.height(),
                "tip_hash": hex::encode(chain.tip().hash()),
                "difficulty_bits": format!("0x{:08x}", chain.tip().header.bits),
                "total_work": chain.total_work().to_string(),
                "total_issued_qcr": format_qcr(chain.total_issued),
                "max_supply_qcr": format_qcr(MAX_SUPPLY),
                "utxo_count": chain.utxos.len(),
                "mempool_len": chain.mempool.len()
            });
            (200, "application/json", json.to_string())
        }
        Err(e) => (
            500,
            "application/json",
            serde_json::json!({ "error": e.to_string() }).to_string(),
        ),
    }
}

fn handle_blocks(data_dir: &Path, query: &str) -> (u16, &'static str, String) {
    let limit: usize = query
        .split('&')
        .find_map(|kv| kv.strip_prefix("limit="))
        .and_then(|v| v.parse().ok())
        .unwrap_or(25)
        .clamp(1, 200);

    match Blockchain::load(data_dir, None) {
        Ok(chain) => {
            let blocks: Vec<serde_json::Value> = chain
                .blocks
                .iter()
                .rev()
                .take(limit)
                .map(|b| {
                    serde_json::json!({
                        "height": b.header.height,
                        "hash": hex::encode(b.hash()),
                        "prev_hash": hex::encode(b.header.prev_hash),
                        "bits": format!("0x{:08x}", b.header.bits),
                        "nonce": b.header.nonce,
                        "timestamp": b.header.timestamp,
                        "tx_count": b.transactions.len()
                    })
                })
                .collect();
            (200, "application/json", serde_json::Value::Array(blocks).to_string())
        }
        Err(e) => (
            500,
            "application/json",
            serde_json::json!({ "error": e.to_string() }).to_string(),
        ),
    }
}

fn handle_address(data_dir: &Path, addr_str: &str) -> (u16, &'static str, String) {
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
    match Blockchain::load(data_dir, None) {
        Ok(chain) => {
            let bal = chain.balance_of(&addr);
            let json = serde_json::json!({
                "address": addr.encode(),
                "spendable_qcr": format_qcr(bal.spendable),
                "immature_qcr": format_qcr(bal.immature),
                "utxo_count": bal.utxo_count
            });
            (200, "application/json", json.to_string())
        }
        Err(e) => (
            500,
            "application/json",
            serde_json::json!({ "error": e.to_string() }).to_string(),
        ),
    }
}

fn render_index_html() -> String {
    r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>QuantaCore (QCR) Block Explorer</title>
<style>
  :root { color-scheme: dark; }
  body { margin: 0; font-family: system-ui, -apple-system, Segoe UI, sans-serif; background: #0b0f17; color: #e6edf3; }
  .wrap { max-width: 1080px; margin: 0 auto; padding: 24px; }
  h1 { margin: 0 0 4px; color: #5ad2ff; font-size: 26px; }
  .sub { color: #8b949e; font-size: 13px; margin-bottom: 20px; }
  .cards { display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 12px; margin-bottom: 20px; }
  .card { background: #141b29; border: 1px solid #243047; border-radius: 10px; padding: 14px; }
  .k { color: #8b949e; font-size: 12px; margin-bottom: 6px; }
  .v { font-size: 18px; font-weight: 600; font-family: ui-monospace, SFMono-Regular, monospace; }
  .search { display: flex; gap: 8px; margin-bottom: 20px; }
  input { flex: 1; background: #141b29; border: 1px solid #243047; color: #e6edf3; border-radius: 8px; padding: 10px 12px; font-family: ui-monospace, monospace; }
  button { background: #1f6feb; color: #fff; border: 0; border-radius: 8px; padding: 10px 16px; cursor: pointer; font-weight: 600; }
  button:hover { background: #388bfd; }
  #addrResult { margin-bottom: 18px; font-family: ui-monospace, monospace; font-size: 13px; }
  table { width: 100%; border-collapse: collapse; background: #141b29; border: 1px solid #243047; border-radius: 10px; overflow: hidden; }
  th, td { text-align: left; padding: 10px 12px; border-bottom: 1px solid #1e2738; font-size: 13px; font-family: ui-monospace, monospace; }
  th { background: #1a2334; color: #8b949e; font-family: system-ui, sans-serif; font-weight: 600; }
  tr:last-child td { border-bottom: 0; }
  .ok { color: #56d364; }
  .err { color: #f85149; }
</style>
</head>
<body>
<div class="wrap">
  <h1>QuantaCore (QCR) Block Explorer</h1>
  <div class="sub">Post-Quantum UTXO Ledger &bull; ML-DSA-65 (FIPS 204) &bull; X25519 + ML-KEM-768 &bull; Argon2id PoW &bull; redb</div>

  <div class="cards">
    <div class="card"><div class="k">Network</div><div class="v" id="net">-</div></div>
    <div class="card"><div class="k">Height</div><div class="v" id="height">-</div></div>
    <div class="card"><div class="k">Total Work</div><div class="v" id="work">-</div></div>
    <div class="card"><div class="k">Mempool Txs</div><div class="v" id="mempool">-</div></div>
    <div class="card"><div class="k">UTXOs</div><div class="v" id="utxos">-</div></div>
    <div class="card"><div class="k">Issued Supply</div><div class="v" id="supply">-</div></div>
  </div>

  <div class="search">
    <input id="addrInput" placeholder="Lookup qcr1... address balance" />
    <button onclick="lookupAddr()">Check Balance</button>
  </div>
  <div id="addrResult"></div>

  <table>
    <thead><tr><th>Height</th><th>Txs</th><th>Bits</th><th>Nonce</th><th>Timestamp</th><th>Hash</th></tr></thead>
    <tbody id="blocks"><tr><td colspan="6">Loading blocks...</td></tr></tbody>
  </table>
</div>
<script>
async function refresh() {
  try {
    const [st, blks] = await Promise.all([
      fetch('/api/status').then(r => r.json()),
      fetch('/api/blocks?limit=25').then(r => r.json())
    ]);
    document.getElementById('net').textContent = st.network;
    document.getElementById('height').textContent = st.height;
    document.getElementById('work').textContent = st.total_work;
    document.getElementById('mempool').textContent = st.mempool_len;
    document.getElementById('utxos').textContent = st.utxo_count;
    document.getElementById('supply').textContent = st.total_issued_qcr.split('.')[0] + ' QCR';
    const tbody = document.getElementById('blocks');
    tbody.innerHTML = blks.map(b =>
      `<tr><td>${b.height}</td><td>${b.tx_count}</td><td>${b.bits}</td><td>${b.nonce}</td><td>${b.timestamp}</td><td>${b.hash.slice(0,24)}...</td></tr>`
    ).join('');
  } catch (e) { console.error(e); }
}
async function lookupAddr() {
  const addr = document.getElementById('addrInput').value.trim();
  const out = document.getElementById('addrResult');
  if (!addr) return;
  const r = await fetch('/api/address/' + encodeURIComponent(addr));
  const d = await r.json();
  if (!r.ok) { out.innerHTML = `<span class="err">${d.error}</span>`; return; }
  out.innerHTML = `<span class="ok">${d.address}</span> &mdash; Spendable: <b>${d.spendable_qcr} QCR</b> | Immature: ${d.immature_qcr} QCR | UTXOs: ${d.utxo_count}`;
}
refresh();
setInterval(refresh, 3000);
</script>
</body>
</html>"#.to_string()
}
