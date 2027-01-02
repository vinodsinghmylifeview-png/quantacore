//! QuantaCore (`QCR`) Desktop GUI — Polished Windows Wallet, CPU Miner, Node & Block Explorer.

use eframe::egui;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::Arc;

use quantacore::chain::Blockchain;
use quantacore::crypto::{algo_name, Address, ALGO_ML_DSA_65, ALGO_SLH_DSA_SHAKE_128F};
use quantacore::p2p::{
    broadcast_block, broadcast_tx, run_node, sync_from_peer, sync_from_peer_with_progress,
    sync_mempool_from_peer, verify_any_peer_and_sync,
};
use quantacore::params::{
    format_qcr, parse_qcr, Network, COIN_NAME, COIN_TICKER, DEFAULT_MAINNET_SEEDS,
    DEFAULT_P2P_PORT, MAX_SUPPLY,
};
use quantacore::wallet::Wallet;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tab {
    WalletAndMine,
    Send,
    Explorer,
    Logs,
}

#[derive(Debug, Clone)]
struct BlockRow {
    height: u64,
    tx_count: usize,
    bits: u32,
    nonce: u64,
    hash_short: String,
}

#[derive(Debug, Clone)]
struct TxDetailRow {
    txid: String,
    is_coinbase: bool,
    algo: String,
    outputs: Vec<(String, String)>, // (amount_qcr, address)
}

enum MinerEvent {
    BlockMined {
        height: u64,
        bits: u32,
        nonce: u64,
        hash_short: String,
        hashrate_hps: f64,
        total_issued: u64,
        total_work: String,
        txs: usize,
    },
    Hashrate(f64),
    RefreshNeeded,
    WaitingRetry(bool),
    Log(String),
    Stopped,
}

enum SyncEvent {
    Progress { current: u64, target: u64 },
    Done { message: String, ok: bool },
}

fn format_unix_utc(ts: u64) -> String {
    let secs_in_day = ts % 86_400;
    let hour = secs_in_day / 3_600;
    let minute = (secs_in_day % 3_600) / 60;
    let second = secs_in_day % 60;

    // Civil date from days since 1970-01-01 (Howard Hinnant's algorithm)
    let z = (ts / 86_400) as i64 + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{y:04}-{m:02}-{d:02} {hour:02}:{minute:02}:{second:02} UTC")
}

struct QuantaCoreApp {
    active_tab: Tab,

    // Paths & auth
    wallet_path: String,
    data_dir: String,
    password: String,
    peer_addr: String,
    node_bind: String,
    node_running: bool,
    external_node_detected: bool,

    // Wallet creation / recovery options
    wallet_algo_id: u8,
    use_mnemonic: bool,
    last_mnemonic: String,
    restore_phrase: String,

    // Wallet snapshot
    address: String,
    network_label: String,
    chain_height: u64,
    total_issued: u64,
    total_work: String,
    mempool_len: usize,
    spendable: u64,
    immature: u64,
    utxo_count: usize,
    utxo_summary: quantacore::chain::UtxoSummary,

    // Explorer snapshot
    recent_blocks: Vec<BlockRow>,
    selected_block_height: Option<u64>,
    selected_block_timestamp: u64,
    selected_block_confs: u64,
    selected_block_txs: Vec<TxDetailRow>,

    // Send form
    send_to: String,
    send_amount: String,
    send_fee: String,
    send_status: Option<(bool, String)>,

    // Miner state
    max_threads: usize,
    threads: usize,
    mining: bool,
    waiting_retry: bool,
    auto_retry_sync: bool,
    auto_retry_flag: Arc<AtomicBool>,
    stop_flag: Arc<AtomicBool>,
    miner_rx: Option<Receiver<MinerEvent>>,
    blocks_mined_session: u64,
    last_hashrate: f64,

    // Background Sync Peer state
    syncing: bool,
    sync_current: u64,
    sync_target: u64,
    sync_rx: Option<Receiver<SyncEvent>>,

    // Log console
    logs: Vec<String>,
}

impl Default for QuantaCoreApp {
    fn default() -> Self {
        let max_threads = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1);
        let default_threads = (max_threads / 2).max(1);
        let mut app = Self {
            active_tab: Tab::WalletAndMine,
            wallet_path: "./wallet.json".to_string(),
            data_dir: "./data".to_string(),
            password: String::new(),
            peer_addr: DEFAULT_MAINNET_SEEDS
                .first()
                .copied()
                .unwrap_or("")
                .to_string(),
            node_bind: format!("127.0.0.1:{DEFAULT_P2P_PORT}"),
            node_running: false,
            external_node_detected: false,
            wallet_algo_id: ALGO_ML_DSA_65,
            use_mnemonic: true,
            last_mnemonic: String::new(),
            restore_phrase: String::new(),
            address: String::new(),
            network_label: "not loaded".to_string(),
            chain_height: 0,
            total_issued: 0,
            total_work: "0".to_string(),
            mempool_len: 0,
            spendable: 0,
            immature: 0,
            utxo_count: 0,
            utxo_summary: quantacore::chain::UtxoSummary::default(),
            recent_blocks: Vec::new(),
            selected_block_height: None,
            selected_block_timestamp: 0,
            selected_block_confs: 0,
            selected_block_txs: Vec::new(),
            send_to: String::new(),
            send_amount: "10".to_string(),
            send_fee: "0.01".to_string(),
            send_status: None,
            max_threads,
            threads: default_threads,
            mining: false,
            waiting_retry: false,
            auto_retry_sync: true,
            auto_retry_flag: Arc::new(AtomicBool::new(true)),
            stop_flag: Arc::new(AtomicBool::new(false)),
            miner_rx: None,
            blocks_mined_session: 0,
            last_hashrate: 0.0,
            syncing: false,
            sync_current: 0,
            sync_target: 0,
            sync_rx: None,
            logs: vec![format!(
                "Welcome to {COIN_NAME} ({COIN_TICKER}) — ML-DSA-65 | X25519 + ML-KEM-768 | Argon2id PoW | redb"
            )],
        };
        // Only read the lightweight public address on startup so the GUI opens instantly
        // even when chain.redb has tens of thousands of blocks.
        let wallet_p = PathBuf::from(&app.wallet_path);
        if wallet_p.exists() {
            if let Ok(addr) = Wallet::read_address_only(&wallet_p) {
                app.address = addr.encode();
            }
        }
        app.detect_external_node();
        app.log("Ready. Click 'Refresh' to load your chain balance, or 'Init Mainnet' / 'Init Devnet' for a new folder.");
        app
    }
}

impl QuantaCoreApp {
    fn detect_external_node(&mut self) {
        if self.node_running {
            self.external_node_detected = false;
            return;
        }
        // Convert wildcard bind (`0.0.0.0:9333`) to loopback (`127.0.0.1:9333`) for probing.
        let probe = self
            .node_bind
            .trim()
            .replace("0.0.0.0:", "127.0.0.1:");
        if let Ok(sock_addr) = probe.parse::<std::net::SocketAddr>() {
            self.external_node_detected = std::net::TcpStream::connect_timeout(
                &sock_addr,
                std::time::Duration::from_millis(120),
            )
            .is_ok();
        } else {
            self.external_node_detected = false;
        }
    }
    fn log(&mut self, msg: impl Into<String>) {
        self.logs.push(msg.into());
        if self.logs.len() > 250 {
            self.logs.remove(0);
        }
    }

    fn refresh_status(&mut self) {
        self.detect_external_node();
        let wallet_p = PathBuf::from(&self.wallet_path);
        let data_p = PathBuf::from(&self.data_dir);

        if wallet_p.exists() {
            if let Ok(addr) = Wallet::read_address_only(&wallet_p) {
                self.address = addr.encode();
            }
        }

        if let Ok(chain) = Blockchain::load(&data_p, None) {
            self.network_label = chain.network.name().to_string();
            self.chain_height = chain.height();
            self.total_issued = chain.total_issued;
            self.total_work = chain.total_work().to_string();
            self.mempool_len = chain.mempool.len();

            if let Ok(addr) = Address::decode(&self.address) {
                let bal = chain.balance_of(&addr);
                self.spendable = bal.spendable;
                self.immature = bal.immature;
                self.utxo_count = bal.utxo_count;
                self.utxo_summary = chain.utxo_summary_of(&addr);
            }

            self.recent_blocks = chain
                .blocks
                .iter()
                .rev()
                .take(50)
                .map(|b| BlockRow {
                    height: b.header.height,
                    tx_count: b.transactions.len(),
                    bits: b.header.bits,
                    nonce: b.header.nonce,
                    hash_short: hex::encode(b.hash())[..16].to_string(),
                })
                .collect();
        }
    }

    fn inspect_block(&mut self, height: u64) {
        let data_p = PathBuf::from(&self.data_dir);
        match Blockchain::load(&data_p, None) {
            Ok(chain) => {
                if let Some(blk) = chain.blocks.get(height as usize) {
                    self.selected_block_height = Some(height);
                    self.selected_block_timestamp = blk.header.timestamp;
                    self.selected_block_confs = chain.height().saturating_sub(height) + 1;
                    self.selected_block_txs = blk
                        .transactions
                        .iter()
                        .map(|tx| {
                            let algo = if tx.is_coinbase() {
                                "Coinbase".to_string()
                            } else {
                                tx.inputs
                                    .first()
                                    .map(|i| algo_name(i.algo_id).to_string())
                                    .unwrap_or_else(|| "Unknown".to_string())
                            };
                            let outputs = tx
                                .outputs
                                .iter()
                                .map(|o| (format_qcr(o.amount), o.address().encode()))
                                .collect();
                            TxDetailRow {
                                txid: hex::encode(tx.txid()),
                                is_coinbase: tx.is_coinbase(),
                                algo,
                                outputs,
                            }
                        })
                        .collect();
                } else {
                    self.log(format!("Block #{height} not found in local DB."));
                }
            }
            Err(e) => self.log(format!("Inspect block failed: {e}")),
        }
    }

    fn create_wallet(&mut self) {
        if self.password.is_empty() {
            self.log("Error: enter a password first to encrypt your post-quantum wallet.");
            return;
        }
        let path = PathBuf::from(&self.wallet_path);
        if path.exists() {
            self.log(format!(
                "Error: '{}' already exists. Choose a different path.",
                path.display()
            ));
            return;
        }
        let algo = self.wallet_algo_id;
        let result = if self.use_mnemonic {
            Wallet::generate_with_mnemonic(algo).and_then(|(w, phrase)| {
                let addr = w.address().encode();
                w.save_encrypted(&path, &self.password)?;
                Ok((addr, Some(phrase)))
            })
        } else {
            Wallet::generate_with_algo(algo).and_then(|w| {
                let addr = w.address().encode();
                w.save_encrypted(&path, &self.password)?;
                Ok((addr, None))
            })
        };
        match result {
            Ok((addr, maybe_phrase)) => {
                self.address = addr.clone();
                if let Some(phrase) = maybe_phrase {
                    self.last_mnemonic = phrase;
                    self.log(format!(
                        "Created {} wallet with 24-word BIP-39 recovery phrase: {addr}",
                        algo_name(algo)
                    ));
                } else {
                    self.last_mnemonic.clear();
                    self.log(format!("Created {} wallet: {addr}", algo_name(algo)));
                }
                self.refresh_status();
            }
            Err(e) => self.log(format!("Failed to create wallet: {e}")),
        }
    }

    fn restore_wallet(&mut self) {
        if self.password.is_empty() {
            self.log("Error: enter a password first to encrypt the restored wallet.");
            return;
        }
        if self.restore_phrase.trim().is_empty() {
            self.log("Error: paste your 24-word BIP-39 recovery phrase.");
            return;
        }
        let path = PathBuf::from(&self.wallet_path);
        if path.exists() {
            self.log(format!(
                "Error: '{}' already exists. Choose a different Wallet File path.",
                path.display()
            ));
            return;
        }
        let algo = self.wallet_algo_id;
        match Wallet::restore_from_mnemonic(algo, &self.restore_phrase).and_then(|w| {
            let addr = w.address().encode();
            w.save_encrypted(&path, &self.password)?;
            Ok(addr)
        }) {
            Ok(addr) => {
                self.address = addr.clone();
                self.restore_phrase.clear();
                self.log(format!("Restored {} wallet: {addr}", algo_name(algo)));
                self.refresh_status();
            }
            Err(e) => self.log(format!("Restore failed: {e}")),
        }
    }

    fn init_chain(&mut self, network: Network) {
        let data_p = PathBuf::from(&self.data_dir);
        match Blockchain::init(&data_p, network) {
            Ok(_) => {
                self.log(format!(
                    "Initialized {COIN_NAME} ({network}) binary DB (chain.redb) at {}",
                    data_p.display()
                ));
                self.refresh_status();
            }
            Err(e) => self.log(format!("Chain init error: {e}")),
        }
    }

    fn verify_chain(&mut self) {
        let data_p = PathBuf::from(&self.data_dir);
        match Blockchain::load(&data_p, None).and_then(|c| {
            c.verify_full_chain()?;
            Ok((c.blocks.len(), c.height(), c.network))
        }) {
            Ok((n, h, net)) => self.log(format!(
                "OK: Verified {n} blocks (height 0..={h}) on {net} — PoW, Merkle, ML-DSA-65 & 10B cap valid."
            )),
            Err(e) => self.log(format!("Chain verify failed: {e}")),
        }
    }

    fn sync_peer(&mut self) {
        if self.syncing {
            return;
        }
        let peer = self.peer_addr.trim().to_string();
        if peer.is_empty() {
            self.log("Error: enter a peer address (e.g. 157.20.183.142:9333) to sync.");
            return;
        }
        let data_p = PathBuf::from(&self.data_dir);
        let (tx, rx): (Sender<SyncEvent>, Receiver<SyncEvent>) = channel();
        self.sync_rx = Some(rx);
        self.syncing = true;
        self.sync_current = self.chain_height;
        self.sync_target = 0;
        self.log(format!("Syncing from {peer} in background..."));

        std::thread::spawn(move || {
            let outcome = Blockchain::load(&data_p, None).map_err(|e| format!("Load chain error: {e}")).and_then(|mut chain| {
                let tx_prog = tx.clone();
                sync_from_peer_with_progress(&mut chain, &peer, move |current, target| {
                    let _ = tx_prog.send(SyncEvent::Progress { current, target });
                })
                .map(|(n, reorged)| {
                    if reorged {
                        format!(
                            "Reorganized onto heavier chain from {peer} ({n} blocks, height={}).",
                            chain.height()
                        )
                    } else {
                        format!(
                            "Synced {n} block(s) from {peer} (height={}).",
                            chain.height()
                        )
                    }
                })
                .map_err(|e| format!("Sync failed: {e}"))
            });
            match outcome {
                Ok(message) => {
                    let _ = tx.send(SyncEvent::Done { message, ok: true });
                }
                Err(message) => {
                    let _ = tx.send(SyncEvent::Done { message, ok: false });
                }
            }
        });
    }

    fn poll_sync_events(&mut self) {
        let mut finished = false;
        let mut refresh = false;
        let mut events = Vec::new();
        if let Some(rx) = &self.sync_rx {
            while let Ok(ev) = rx.try_recv() {
                events.push(ev);
            }
        }
        for ev in events {
            match ev {
                SyncEvent::Progress { current, target } => {
                    self.sync_current = current;
                    self.sync_target = target;
                    self.chain_height = current;
                }
                SyncEvent::Done { message, ok } => {
                    self.log(message);
                    finished = true;
                    refresh = ok;
                }
            }
        }
        if finished {
            self.syncing = false;
            self.sync_rx = None;
            if refresh {
                self.refresh_status();
            }
        }
    }

    fn start_local_node(&mut self) {
        if self.node_running {
            return;
        }
        let data_p = PathBuf::from(&self.data_dir);
        let chain = match Blockchain::load(&data_p, None) {
            Ok(c) => c,
            Err(_) => {
                self.log("Initialize a chain first (click 'Init Devnet') before starting a node.");
                return;
            }
        };
        let bind = self.node_bind.trim().to_string();
        let peer = self.peer_addr.trim().to_string();
        let seeds = if peer.is_empty() {
            Vec::new()
        } else {
            vec![peer]
        };
        self.node_running = true;
        self.log(format!(
            "Starting encrypted X25519 + ML-KEM-768 P2P node on {bind}..."
        ));
        std::thread::spawn(move || {
            let _ = run_node(chain, &bind, &seeds, None);
        });
    }

    fn send_tx(&mut self) {
        if self.password.is_empty() {
            let msg = "Error: enter your wallet password (in Wallet & Mine tab) to sign transactions.".to_string();
            self.send_status = Some((false, msg.clone()));
            self.log(msg);
            return;
        }
        let to_addr = match Address::decode(self.send_to.trim()) {
            Ok(a) => a,
            Err(e) => {
                let msg = format!("Invalid recipient address: {e}");
                self.send_status = Some((false, msg.clone()));
                self.log(msg);
                return;
            }
        };
        let amount = match parse_qcr(&self.send_amount) {
            Ok(a) => a,
            Err(e) => {
                let msg = format!("Invalid amount: {e}");
                self.send_status = Some((false, msg.clone()));
                self.log(msg);
                return;
            }
        };
        let fee = match parse_qcr(&self.send_fee) {
            Ok(f) => f,
            Err(e) => {
                let msg = format!("Invalid fee: {e}");
                self.send_status = Some((false, msg.clone()));
                self.log(msg);
                return;
            }
        };
        let wallet = match Wallet::load_encrypted(&PathBuf::from(&self.wallet_path), &self.password)
        {
            Ok(w) => w,
            Err(e) => {
                let msg = format!("Unlock wallet failed: {e}");
                self.send_status = Some((false, msg.clone()));
                self.log(msg);
                return;
            }
        };
        let mut chain = match Blockchain::load(&PathBuf::from(&self.data_dir), None) {
            Ok(c) => c,
            Err(e) => {
                let msg = format!("Load chain error: {e}");
                self.send_status = Some((false, msg.clone()));
                self.log(msg);
                return;
            }
        };
        match chain.create_and_submit_tx(&wallet, to_addr, amount, fee) {
            Ok(txid) => {
                let id_short = &hex::encode(txid)[..16];
                let mut status_msg = format!(
                    "Signed ML-DSA-65 tx {id_short}... ({} QCR, fee {} QCR)",
                    format_qcr(amount),
                    format_qcr(fee)
                );
                let mut all_ok = true;
                self.log(status_msg.clone());
                let peer = self.peer_addr.trim().to_string();
                if !peer.is_empty() {
                    if let Some(tx) = chain.mempool.iter().find(|t| t.txid() == txid) {
                        for (p, outcome) in broadcast_tx(&[peer], chain.network, tx) {
                            match outcome {
                                Ok(()) => {
                                    let bmsg = format!("Broadcast tx to {p}: OK");
                                    status_msg.push_str(&format!("\n{bmsg}"));
                                    self.log(bmsg);
                                }
                                Err(e) => {
                                    all_ok = false;
                                    let bmsg = format!("Broadcast tx to {p} failed: {e}");
                                    status_msg.push_str(&format!("\n{bmsg}"));
                                    self.log(bmsg);
                                }
                            }
                        }
                    }
                }
                self.send_status = Some((all_ok, status_msg));
                self.refresh_status();
            }
            Err(e) => {
                let msg = format!("Send failed: {e}");
                self.send_status = Some((false, msg.clone()));
                self.log(msg);
            }
        }
    }

    fn start_mining(&mut self) {
        if self.mining {
            return;
        }
        let wallet_p = PathBuf::from(&self.wallet_path);
        if !wallet_p.exists() {
            self.log("Step 1: Enter a password and click 'Create Wallet' first.");
            return;
        }
        let miner_addr = match Wallet::read_address_only(&wallet_p) {
            Ok(a) => a,
            Err(e) => {
                self.log(format!("Wallet error: {e}"));
                return;
            }
        };
        let data_p = PathBuf::from(&self.data_dir);
        let threads = self.threads.max(1);
        let peer_list: Vec<String> = self
            .peer_addr
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        let peer = peer_list.first().cloned().unwrap_or_default();

        let stop = Arc::new(AtomicBool::new(false));
        self.stop_flag = Arc::clone(&stop);
        let auto_retry_flag = Arc::new(AtomicBool::new(self.auto_retry_sync));
        self.auto_retry_flag = Arc::clone(&auto_retry_flag);
        let (tx, rx): (Sender<MinerEvent>, Receiver<MinerEvent>) = channel();
        self.miner_rx = Some(rx);
        self.mining = true;
        self.waiting_retry = false;
        self.log("Starting miner (loading chain & verifying peer in background)...");

        std::thread::spawn(move || {
            let sleep_cancellable = |secs: u64| -> bool {
                for _ in 0..(secs * 4) {
                    if stop.load(Ordering::Relaxed) {
                        return false;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(250));
                }
                !stop.load(Ordering::Relaxed)
            };

            let mut chain = match Blockchain::load(&data_p, None) {
                Ok(c) => c,
                Err(_) => {
                    let _ = tx.send(MinerEvent::Log(
                        "Step 2: Click 'Init Mainnet' / 'Init Devnet' first to initialize chain.redb."
                            .to_string(),
                    ));
                    let _ = tx.send(MinerEvent::Stopped);
                    return;
                }
            };

            // Mainnet safety gate runs in the background thread so the GUI never freezes.
            let require_peer = chain.network == Network::Mainnet;
            if require_peer && peer_list.is_empty() {
                let _ = tx.send(MinerEvent::Log(
                    "Mainnet mining blocked: enter one or more Peer addresses (comma-separated, e.g. 157.20.183.142:9333) first."
                        .to_string(),
                ));
                let _ = tx.send(MinerEvent::Stopped);
                return;
            }
            if require_peer {
                // `Blockchain::load()` already validated genesis, linkage, MTP, supply cap,
                // and duplicate-coinbase uniqueness. Running `verify_full_chain()` here
                // re-hashed every historical block with 64 MiB Argon2id (6,400+ blocks = minutes!).
                // Users can run full Argon2id re-verification anytime via the "Verify Chain" button.
                let _ = tx.send(MinerEvent::Log(format!(
                    "Loaded local chain ({} block(s)); verifying peer...",
                    chain.blocks.len()
                )));
                loop {
                    if stop.load(Ordering::Relaxed) {
                        let _ = tx.send(MinerEvent::Stopped);
                        return;
                    }
                    match verify_any_peer_and_sync(&mut chain, &peer_list) {
                        Ok((active, st, synced, reorged)) => {
                            let _ = tx.send(MinerEvent::WaitingRetry(false));
                            let _ = tx.send(MinerEvent::Log(format!(
                                "Mainnet peer verified ({active}): net={} | genesis={}... | synced={synced} | reorged={reorged} | height={}",
                                st.network,
                                &hex::encode(st.genesis_hash)[..12],
                                chain.height()
                            )));
                            let _ = tx.send(MinerEvent::RefreshNeeded);
                            break;
                        }
                        Err(e) => {
                            if auto_retry_flag.load(Ordering::Relaxed) {
                                let _ = tx.send(MinerEvent::WaitingRetry(true));
                                let _ = tx.send(MinerEvent::Log(format!(
                                    "Peer sync failed ({e}) — retrying sync in 10s..."
                                )));
                                if !sleep_cancellable(10) {
                                    let _ = tx.send(MinerEvent::Stopped);
                                    return;
                                }
                            } else {
                                let _ = tx.send(MinerEvent::Log(format!(
                                    "Mainnet mining blocked — peer check/sync failed: {e}"
                                )));
                                let _ = tx.send(MinerEvent::Stopped);
                                return;
                            }
                        }
                    }
                }
            }

            let _ = tx.send(MinerEvent::Log(format!(
                "Started Argon2id CPU miner on {} ({threads} thread(s))...",
                chain.network
            )));

            while !stop.load(Ordering::Relaxed) {
                if require_peer {
                    match verify_any_peer_and_sync(&mut chain, &peer_list) {
                        Ok((active, _, synced, reorged)) => {
                            if reorged {
                                let _ = tx.send(MinerEvent::Log(format!(
                                    "Heavier valid chain received from {active} (height={}); switching.",
                                    chain.height()
                                )));
                            } else if synced > 0 {
                                let _ = tx.send(MinerEvent::Log(format!(
                                    "Synced {synced} newer block(s) from {active} (height={}).",
                                    chain.height()
                                )));
                            }
                        }
                        Err(e) => {
                            if auto_retry_flag.load(Ordering::Relaxed) {
                                let _ = tx.send(MinerEvent::WaitingRetry(true));
                                let _ = tx.send(MinerEvent::Log(format!(
                                    "Mining PAUSED — {e}. Auto-retry sync every 10s..."
                                )));
                                let mut resynced = false;
                                while !stop.load(Ordering::Relaxed) {
                                    if !sleep_cancellable(10) {
                                        break;
                                    }
                                    match verify_any_peer_and_sync(&mut chain, &peer_list) {
                                        Ok((active, _, synced, reorged)) => {
                                            let _ = tx.send(MinerEvent::WaitingRetry(false));
                                            let _ = tx.send(MinerEvent::RefreshNeeded);
                                            let _ = tx.send(MinerEvent::Log(format!(
                                                "Peer synced again ({active}, synced={synced}, reorged={reorged}, height={}) — resuming mining automatically!",
                                                chain.height()
                                            )));
                                            resynced = true;
                                            break;
                                        }
                                        Err(retry_err) => {
                                            if !auto_retry_flag.load(Ordering::Relaxed) {
                                                let _ = tx.send(MinerEvent::Log(format!(
                                                    "Auto-retry disabled; stopping miner ({retry_err})."
                                                )));
                                                break;
                                            }
                                            let _ = tx.send(MinerEvent::Log(format!(
                                                "Still waiting for sync ({retry_err}) — retrying in 10s..."
                                            )));
                                        }
                                    }
                                }
                                if resynced {
                                    continue;
                                }
                                break;
                            } else {
                                let _ = tx.send(MinerEvent::Log(format!(
                                    "Mining PAUSED — all peers disconnected or stale/invalid: {e}"
                                )));
                                break;
                            }
                        }
                    }
                }

                let _ = chain.refresh_mempool();
                if !peer.is_empty() {
                    if let Ok(added) = sync_mempool_from_peer(&mut chain, &peer) {
                        if added > 0 {
                            let _ = tx.send(MinerEvent::Log(format!(
                                "Pulled {added} pending mempool tx(s) from {peer}."
                            )));
                        }
                    }
                }
                let template = chain.create_block_template(miner_addr);
                let height = template.header.height;
                let tx_count = template.transactions.len();
                let _ = tx.send(MinerEvent::Log(format!(
                    "Mining block #{height} ({tx_count} txs, {threads} thread(s))..."
                )));

                let live_counter = Arc::new(std::sync::atomic::AtomicU64::new(0));
                let reporter_done = Arc::new(AtomicBool::new(false));
                let reporter_handle = {
                    let c = Arc::clone(&live_counter);
                    let done = Arc::clone(&reporter_done);
                    let stop_r = Arc::clone(&stop);
                    let tx_r = tx.clone();
                    std::thread::spawn(move || {
                        let start = std::time::Instant::now();
                        while !done.load(Ordering::Relaxed) && !stop_r.load(Ordering::Relaxed) {
                            std::thread::sleep(std::time::Duration::from_secs(1));
                            if done.load(Ordering::Relaxed) || stop_r.load(Ordering::Relaxed) {
                                break;
                            }
                            let h = c.load(Ordering::Relaxed);
                            let dt = start.elapsed().as_secs_f64().max(0.1);
                            let _ = tx_r.send(MinerEvent::Hashrate(h as f64 / dt));
                        }
                    })
                };

                let mine_res = quantacore::miner::mine_block_cancellable_with_counter(
                    template,
                    chain.network,
                    threads,
                    &stop,
                    Some(&live_counter),
                );
                reporter_done.store(true, Ordering::Relaxed);
                let _ = reporter_handle.join();

                match mine_res {
                    Some(res) => {
                        let hash_short = hex::encode(res.block.hash())[..16].to_string();
                        let bits = res.block.header.bits;
                        let nonce = res.block.header.nonce;
                        let block_clone = res.block.clone();

                        // When connected to a peer, broadcast FIRST before committing locally
                        // so losing a PoW race never traps this miner on a stale local fork.
                        if !peer.is_empty() {
                            let outcomes =
                                broadcast_block(&[peer.clone()], chain.network, &block_clone);
                            let rejected = outcomes
                                .into_iter()
                                .find_map(|(p, r)| r.err().map(|e| (p, e)));
                            if let Some((p, err_msg)) = rejected {
                                let _ = tx.send(MinerEvent::Log(format!(
                                    "Stale/rejected #{height} by {p} ({err_msg}) — discarding & syncing..."
                                )));
                                let _ = sync_from_peer(&mut chain, &p);
                                continue;
                            }
                        }

                        match chain.add_block(res.block) {
                            Ok(()) => {
                                let _ = tx.send(MinerEvent::BlockMined {
                                    height,
                                    bits,
                                    nonce,
                                    hash_short,
                                    hashrate_hps: res.hashrate_hps,
                                    total_issued: chain.total_issued,
                                    total_work: chain.total_work().to_string(),
                                    txs: tx_count,
                                });
                            }
                            Err(e) => {
                                let _ = tx.send(MinerEvent::Log(format!("Block rejected: {e}")));
                            }
                        }
                    }
                    None => break,
                }
            }
            let _ = tx.send(MinerEvent::Stopped);
        });
    }

    fn stop_mining(&mut self) {
        if self.mining {
            self.stop_flag.store(true, Ordering::Relaxed);
            self.log("Stopping miner...");
        }
    }

    fn poll_miner_events(&mut self) {
        let mut stopped = false;
        let mut events = Vec::new();
        if let Some(rx) = &self.miner_rx {
            while let Ok(ev) = rx.try_recv() {
                events.push(ev);
            }
        }
        for ev in events {
            match ev {
                MinerEvent::BlockMined {
                    height,
                    bits,
                    nonce,
                    hash_short,
                    hashrate_hps,
                    total_issued,
                    total_work,
                    txs,
                } => {
                    self.blocks_mined_session += 1;
                    self.last_hashrate = hashrate_hps;
                    self.chain_height = height;
                    self.total_issued = total_issued;
                    self.total_work = total_work;
                    self.recent_blocks.insert(
                        0,
                        BlockRow {
                            height,
                            tx_count: txs,
                            bits,
                            nonce,
                            hash_short: hash_short.clone(),
                        },
                    );
                    if self.recent_blocks.len() > 50 {
                        self.recent_blocks.pop();
                    }
                    self.log(format!(
                        "Mined #{height} | txs={txs} | {hashrate_hps:.1} H/s | hash={hash_short}"
                    ));
                }
                MinerEvent::Hashrate(hps) => self.last_hashrate = hps,
                MinerEvent::RefreshNeeded => self.refresh_status(),
                MinerEvent::WaitingRetry(w) => self.waiting_retry = w,
                MinerEvent::Log(msg) => self.log(msg),
                MinerEvent::Stopped => {
                    stopped = true;
                    self.refresh_status();
                }
            }
        }
        if stopped {
            self.mining = false;
            self.waiting_retry = false;
            self.miner_rx = None;
            self.log("Miner stopped.");
        }
    }
}

impl eframe::App for QuantaCoreApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.poll_miner_events();
        self.poll_sync_events();
        if self.mining || self.syncing {
            ctx.request_repaint_after(std::time::Duration::from_millis(200));
        }

        egui::TopBottomPanel::top("header_bar").show(ctx, |ui| {
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                ui.heading(
                    egui::RichText::new(format!("{COIN_NAME} ({COIN_TICKER})"))
                        .color(egui::Color32::from_rgb(90, 210, 255))
                        .strong(),
                );
                ui.separator();
                ui.label(format!(
                    "Net: {}  |  Height: {}  |  Work: {}  |  Mempool: {}",
                    self.network_label, self.chain_height, self.total_work, self.mempool_len
                ));
            });
            ui.label(
                egui::RichText::new(format!(
                    "Issued: {} / {} {COIN_TICKER}   •   ML-DSA-65 (FIPS 204)   •   X25519 + ML-KEM-768   •   redb",
                    format_qcr(self.total_issued),
                    format_qcr(MAX_SUPPLY)
                ))
                .small()
                .weak(),
            );
            ui.add_space(4.0);

            ui.horizontal(|ui| {
                ui.selectable_value(&mut self.active_tab, Tab::WalletAndMine, "Wallet & Mine");
                ui.selectable_value(&mut self.active_tab, Tab::Send, "Send QCR");
                ui.selectable_value(&mut self.active_tab, Tab::Explorer, "Block Explorer");
                ui.selectable_value(
                    &mut self.active_tab,
                    Tab::Logs,
                    format!("Activity Log ({})", self.logs.len()),
                );
            });
        });

        egui::CentralPanel::default().show(ctx, |ui| match self.active_tab {
            Tab::WalletAndMine => {
                egui::Frame::group(ui.style()).show(ui, |ui| {
                    ui.strong("Wallet & Chain Setup");
                    egui::Grid::new("setup_grid")
                        .num_columns(2)
                        .spacing([10.0, 6.0])
                        .show(ui, |ui| {
                            ui.label("Wallet File:");
                            ui.text_edit_singleline(&mut self.wallet_path);
                            ui.end_row();
                            ui.label("Data Directory:");
                            ui.text_edit_singleline(&mut self.data_dir);
                            ui.end_row();
                            ui.label("Password:");
                            ui.add(
                                egui::TextEdit::singleline(&mut self.password)
                                    .password(true)
                                    .hint_text("Required to create/unlock wallet"),
                            );
                            ui.end_row();
                            ui.label("Peer (optional):");
                            ui.add(
                                egui::TextEdit::singleline(&mut self.peer_addr)
                                    .hint_text("e.g. 127.0.0.1:9333"),
                            );
                            ui.end_row();
                            ui.label("Local Node Bind:");
                            ui.text_edit_singleline(&mut self.node_bind);
                            ui.end_row();
                            ui.label("Signature Algo:");
                            ui.horizontal(|ui| {
                                ui.selectable_value(
                                    &mut self.wallet_algo_id,
                                    ALGO_ML_DSA_65,
                                    "ML-DSA-65 (FIPS 204)",
                                );
                                ui.selectable_value(
                                    &mut self.wallet_algo_id,
                                    ALGO_SLH_DSA_SHAKE_128F,
                                    "SLH-DSA (FIPS 205)",
                                );
                                ui.checkbox(&mut self.use_mnemonic, "24-word seed");
                            });
                            ui.end_row();
                        });

                    if !self.last_mnemonic.is_empty() {
                        ui.add_space(4.0);
                        ui.colored_label(
                            egui::Color32::from_rgb(255, 205, 80),
                            "Save this 24-word recovery phrase offline (shown once):",
                        );
                        ui.horizontal(|ui| {
                            ui.add(
                                egui::TextEdit::multiline(&mut self.last_mnemonic)
                                    .desired_rows(2)
                                    .interactive(false)
                                    .desired_width(520.0),
                            );
                            ui.vertical(|ui| {
                                if ui.button("Copy Seed").clicked() {
                                    ui.output_mut(|o| o.copied_text = self.last_mnemonic.clone());
                                    self.log("Copied 24-word recovery phrase to clipboard.");
                                }
                                if ui.button("Hide").clicked() {
                                    self.last_mnemonic.clear();
                                }
                            });
                        });
                    }

                    egui::CollapsingHeader::new("Restore Wallet from 24-Word Seed Phrase")
                        .default_open(false)
                        .show(ui, |ui| {
                            ui.add(
                                egui::TextEdit::multiline(&mut self.restore_phrase)
                                    .desired_rows(2)
                                    .hint_text("Paste your 24 BIP-39 words separated by spaces..."),
                            );
                            if ui.button("Restore Wallet").clicked() {
                                self.restore_wallet();
                            }
                        });

                    ui.add_space(4.0);
                    ui.horizontal_wrapped(|ui| {
                        if ui.button("Create Wallet").clicked() {
                            self.create_wallet();
                        }
                        if ui.button("Refresh").clicked() {
                            self.refresh_status();
                        }
                        if ui.button("Init Devnet").clicked() {
                            self.init_chain(Network::Devnet);
                        }
                        if ui.button("Init Mainnet").clicked() {
                            self.init_chain(Network::Mainnet);
                        }
                        if ui.button("Verify Chain").clicked() {
                            self.verify_chain();
                        }
                        if self.syncing {
                            ui.add_enabled(false, egui::Button::new("Syncing..."));
                        } else if ui.button("Sync Peer").clicked() {
                            self.sync_peer();
                        }
                        if self.node_running {
                            ui.label(
                                egui::RichText::new("● Node Running")
                                    .color(egui::Color32::from_rgb(80, 220, 120)),
                            );
                        } else if self.external_node_detected {
                            ui.add_enabled(false, egui::Button::new("Start Local Node"))
                                .on_disabled_hover_text(
                                    "A node is already running on this port (external Seed Node detected).",
                                );
                            ui.label(
                                egui::RichText::new("● Seed Node Active")
                                    .color(egui::Color32::from_rgb(90, 210, 255)),
                            );
                        } else if ui.button("Start Local Node").clicked() {
                            self.start_local_node();
                        }
                    });
                    if self.syncing {
                        ui.add_space(6.0);
                        let frac = if self.sync_target > 0 {
                            (self.sync_current as f32 / self.sync_target as f32).clamp(0.0, 1.0)
                        } else {
                            0.0
                        };
                        let text = if self.sync_target > 0 {
                            format!(
                                "Syncing: {} / {} blocks ({:.1}%)",
                                self.sync_current,
                                self.sync_target,
                                frac * 100.0
                            )
                        } else {
                            "Connecting to peer...".to_string()
                        };
                        ui.add(egui::ProgressBar::new(frac).text(text).animate(true));
                    }
                });

                ui.add_space(8.0);
                egui::Frame::group(ui.style()).show(ui, |ui| {
                    ui.strong("Balance");
                    if self.address.is_empty() {
                        ui.weak("No wallet loaded yet.");
                    } else {
                        ui.horizontal(|ui| {
                            ui.monospace(&self.address);
                            if ui.button("Copy").clicked() {
                                ui.output_mut(|o| o.copied_text = self.address.clone());
                                self.log("Copied qcr1 address to clipboard.");
                            }
                        });
                        ui.label(format!(
                            "Spendable: {} {COIN_TICKER}   |   Immature: {} {COIN_TICKER}   |   UTXOs: {}",
                            format_qcr(self.spendable),
                            format_qcr(self.immature),
                            self.utxo_count
                        ));
                        let s = self.utxo_summary;
                        ui.small(format!(
                            "Notes:  ≤100: {}  |  100–2.5k: {}  |  2.5k–50k: {}  |  >50k: {}",
                            s.le_100_count, s.le_2500_count, s.le_50k_count, s.gt_50k_count
                        ));
                        if s.spendable_count >= 2 {
                            ui.horizontal(|ui| {
                                let lbl = format!(
                                    "Consolidate UTXOs (merge up to 200 small → 1, fee 0.01 QCR)"
                                );
                                if ui.button(lbl).clicked() {
                                    if self.mining {
                                        self.log("Stop mining first before consolidating UTXOs.");
                                    } else if self.password.is_empty() {
                                        self.log("Enter your wallet Password above first to consolidate UTXOs.");
                                    } else {
                                        let w_path = PathBuf::from(self.wallet_path.trim());
                                        let d_path = PathBuf::from(self.data_dir.trim());
                                        let peer_list: Vec<String> = self
                                            .peer_addr
                                            .split(',')
                                            .map(|s| s.trim().to_string())
                                            .filter(|s| !s.is_empty())
                                            .collect();
                                        let res = (|| -> Result<String, String> {
                                            let w = Wallet::load_encrypted(&w_path, &self.password)
                                                .map_err(|e| e.to_string())?;
                                            let mut c = Blockchain::load(&d_path, None)
                                                .map_err(|e| e.to_string())?;
                                            let (txid, merged, out_q) = c
                                                .consolidate_utxos(&w, 200, 1_000_000)
                                                .map_err(|e| e.to_string())?;
                                            let txid_hex = hex::encode(txid);
                                            if !peer_list.is_empty() {
                                                if let Some(tx) = c.mempool.iter().find(|t| t.txid() == txid).cloned() {
                                                    let _ = broadcast_tx(&peer_list, c.network, &tx);
                                                }
                                            }
                                            Ok(format!(
                                                "Consolidated {merged} UTXO(s) → {} QCR! TxID: {txid_hex}",
                                                format_qcr(out_q)
                                            ))
                                        })();
                                        match res {
                                            Ok(msg) => {
                                                self.log(msg);
                                                self.refresh_status();
                                            }
                                            Err(e) => self.log(format!("Consolidate failed: {e}")),
                                        }
                                    }
                                }
                            });
                        }
                    }
                });

                ui.add_space(8.0);
                egui::Frame::group(ui.style()).show(ui, |ui| {
                    ui.strong("One-Click CPU Miner (Argon2id PoW)");
                    ui.horizontal(|ui| {
                        ui.label("CPU Threads:");
                        ui.add(egui::Slider::new(&mut self.threads, 1..=self.max_threads));
                    });
                    if ui
                        .checkbox(
                            &mut self.auto_retry_sync,
                            "Auto-retry sync & resume mining on error (every 10s)",
                        )
                        .changed()
                    {
                        self.auto_retry_flag
                            .store(self.auto_retry_sync, Ordering::Relaxed);
                    }
                    ui.horizontal(|ui| {
                        if !self.mining {
                            if ui
                                .button(
                                    egui::RichText::new("▶ Start Mining")
                                        .color(egui::Color32::from_rgb(90, 230, 130))
                                        .strong(),
                                )
                                .clicked()
                            {
                                self.start_mining();
                            }
                        } else if ui
                            .button(
                                egui::RichText::new("⏹ Stop Mining")
                                    .color(egui::Color32::from_rgb(255, 110, 110))
                                    .strong(),
                            )
                            .clicked()
                        {
                            self.stop_mining();
                        }
                        let state_label = if self.waiting_retry {
                            "RETRYING SYNC"
                        } else if self.mining {
                            "MINING"
                        } else {
                            "IDLE"
                        };
                        ui.label(format!(
                            "{state_label}  |  Session Blocks: {}  |  Hashrate: {:.1} H/s",
                            self.blocks_mined_session, self.last_hashrate
                        ));
                    });
                });

                ui.add_space(8.0);
                if let Some(last) = self.logs.last() {
                    ui.monospace(format!("Latest: {last}"));
                }
            }

            Tab::Send => {
                egui::Frame::group(ui.style()).show(ui, |ui| {
                    ui.strong("Send QCR (Signed with FIPS 204 ML-DSA-65)");
                    ui.add_space(6.0);
                    egui::Grid::new("send_grid")
                        .num_columns(2)
                        .spacing([10.0, 8.0])
                        .show(ui, |ui| {
                            ui.label("To (qcr1...):");
                            ui.text_edit_singleline(&mut self.send_to);
                            ui.end_row();
                            ui.label("Amount (QCR):");
                            ui.text_edit_singleline(&mut self.send_amount);
                            ui.end_row();
                            ui.label("Fee (QCR):");
                            ui.text_edit_singleline(&mut self.send_fee);
                            ui.end_row();
                        });
                    ui.add_space(6.0);
                    if ui
                        .button(egui::RichText::new("Sign & Send Transaction").strong())
                        .clicked()
                    {
                        self.send_tx();
                    }
                    if let Some((is_ok, ref msg)) = self.send_status {
                        ui.add_space(6.0);
                        let color = if is_ok {
                            egui::Color32::from_rgb(86, 211, 100)
                        } else {
                            egui::Color32::from_rgb(248, 81, 73)
                        };
                        ui.colored_label(color, msg);
                    }
                    ui.add_space(4.0);
                    ui.weak("Tip: Set 'Peer (optional)' in Wallet & Mine to broadcast immediately.");
                });
            }

            Tab::Explorer => {
                ui.horizontal(|ui| {
                    ui.strong("Recent Blocks (from chain.redb)");
                    if ui.button("Refresh Explorer").clicked() {
                        self.refresh_status();
                    }
                });
                if let Some(sel_h) = self.selected_block_height {
                    ui.add_space(4.0);
                    egui::Frame::group(ui.style()).show(ui, |ui| {
                        ui.horizontal(|ui| {
                            ui.strong(format!(
                                "Block #{sel_h} Details — {} confirmation(s)",
                                self.selected_block_confs
                            ));
                            if ui.button("Close").clicked() {
                                self.selected_block_height = None;
                                self.selected_block_timestamp = 0;
                                self.selected_block_txs.clear();
                            }
                        });
                        ui.monospace(format!(
                            "Mined: {} (timestamp: {})",
                            format_unix_utc(self.selected_block_timestamp),
                            self.selected_block_timestamp
                        ));
                        for tx in &self.selected_block_txs {
                            ui.separator();
                            ui.label(
                                egui::RichText::new(if tx.is_coinbase {
                                    "Coinbase Reward".to_string()
                                } else {
                                    format!("Transfer ({})", tx.algo)
                                })
                                .strong(),
                            );
                            ui.horizontal(|ui| {
                                ui.monospace(format!("TxID: {}", tx.txid));
                                if ui.small_button("Copy").clicked() {
                                    ui.output_mut(|o| o.copied_text = tx.txid.clone());
                                }
                            });
                            for (amt, addr) in &tx.outputs {
                                ui.monospace(format!("  -> {amt} {COIN_TICKER} to {addr}"));
                            }
                        }
                    });
                }
                ui.add_space(6.0);
                let mut inspect_target: Option<u64> = None;
                egui::ScrollArea::vertical().show(ui, |ui| {
                    egui::Grid::new("explorer_grid")
                        .striped(true)
                        .spacing([14.0, 6.0])
                        .show(ui, |ui| {
                            ui.strong("Height");
                            ui.strong("Txs");
                            ui.strong("Bits");
                            ui.strong("Nonce");
                            ui.strong("Hash");
                            ui.strong("Action");
                            ui.end_row();

                            for row in &self.recent_blocks {
                                ui.monospace(format!("#{}", row.height));
                                ui.monospace(row.tx_count.to_string());
                                ui.monospace(format!("0x{:08x}", row.bits));
                                ui.monospace(row.nonce.to_string());
                                ui.monospace(&row.hash_short);
                                if ui.small_button("Inspect").clicked() {
                                    inspect_target = Some(row.height);
                                }
                                ui.end_row();
                            }
                        });
                });
                if let Some(h) = inspect_target {
                    self.inspect_block(h);
                }
            }

            Tab::Logs => {
                ui.horizontal(|ui| {
                    ui.strong("Activity Log");
                    if ui.button("Clear").clicked() {
                        self.logs.clear();
                    }
                });
                ui.add_space(4.0);
                egui::ScrollArea::vertical()
                    .stick_to_bottom(true)
                    .show(ui, |ui| {
                        for line in &self.logs {
                            ui.monospace(line);
                        }
                    });
            }
        });
    }
}

fn main() -> eframe::Result<()> {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([800.0, 600.0])
            .with_min_inner_size([660.0, 480.0]),
        ..Default::default()
    };
    eframe::run_native(
        "QuantaCore (QCR) — Quantum-Safe Wallet & CPU Miner",
        options,
        Box::new(|cc| {
            cc.egui_ctx.options_mut(|o| {
                o.theme_preference = egui::ThemePreference::Dark;
            });
            cc.egui_ctx.set_visuals(egui::Visuals::dark());
            Ok(Box::new(QuantaCoreApp::default()))
        }),
    )
}
