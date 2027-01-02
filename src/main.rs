//! QuantaCore (`QCR`) CLI — Quantum-safe, CPU-minable cryptocurrency node, wallet & miner.

use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand, ValueEnum};
use std::path::PathBuf;

use quantacore::chain::Blockchain;
use quantacore::crypto::{
    algo_name, Address, ALGO_ML_DSA_65, ALGO_SLH_DSA_SHAKE_128F, ML_DSA_65_PK_LEN,
    ML_DSA_65_SIG_LEN, SLH_DSA_PK_LEN, SLH_DSA_SIG_LEN,
};
use quantacore::explorer::run_explorer;
use quantacore::miner::mine_block;
use quantacore::p2p::{
    broadcast_block, broadcast_tx, fetch_peer_list, fetch_peer_status, run_node, sync_from_peer,
    verify_any_peer_and_sync,
};
use quantacore::params::{
    format_qcr, parse_qcr, Network, COIN_NAME, COIN_TICKER, HALVING_INTERVAL,
    INITIAL_BLOCK_REWARD, MAX_SUPPLY, RETARGET_INTERVAL, TARGET_BLOCK_TIME_SECS,
};
use quantacore::pow::{pow_hash, target_to_bits};
use quantacore::wallet::Wallet;

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CliNetwork {
    Mainnet,
    Devnet,
}

impl From<CliNetwork> for Network {
    fn from(value: CliNetwork) -> Self {
        match value {
            CliNetwork::Mainnet => Network::Mainnet,
            CliNetwork::Devnet => Network::Devnet,
        }
    }
}

#[derive(Parser)]
#[command(
    name = "quantacore",
    version,
    about = "QuantaCore (QCR) — Quantum-safe, CPU-minable cryptocurrency (ML-DSA-65 + Argon2id PoW)"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Display QuantaCore protocol specification & security parameters.
    Spec,
    /// Manage encrypted post-quantum wallets.
    Wallet {
        #[command(subcommand)]
        action: WalletAction,
    },
    /// Initialize, inspect, and verify the local blockchain.
    Chain {
        #[command(subcommand)]
        action: ChainAction,
    },
    /// Mine QCR blocks on your Windows CPU.
    Mine {
        /// Path to wallet file receiving mining rewards.
        #[arg(long)]
        wallet: PathBuf,
        /// Blockchain data directory.
        #[arg(long, default_value = "./data")]
        data_dir: PathBuf,
        /// Number of blocks to mine (0 = mine continuously until Ctrl+C).
        #[arg(long, default_value_t = 1)]
        blocks: u64,
        /// Number of CPU worker threads (defaults to half of logical cores, min 1).
        #[arg(long)]
        threads: Option<usize>,
        /// Optional peer node address(es) to broadcast newly mined blocks to.
        /// REQUIRED on `mainnet` (unless `--allow-solo-seed` is explicitly set).
        #[arg(long = "peer")]
        peers: Vec<String>,
        /// Allow mining on `mainnet` without a peer (ONLY for bootstrapping the very first seed node).
        #[arg(long, default_value_t = false)]
        allow_solo_seed: bool,
    },
    /// Create and submit quantum-signed (ML-DSA-65) transactions.
    Tx {
        #[command(subcommand)]
        action: TxAction,
    },
    /// Run a hybrid post-quantum encrypted (`X25519 + ML-KEM-768`) P2P node.
    Node {
        /// Blockchain data directory.
        #[arg(long, default_value = "./data")]
        data_dir: PathBuf,
        /// Local TCP address to listen on.
        #[arg(long, default_value = "127.0.0.1:9333")]
        bind: String,
        /// Public address advertised to other peers (e.g. `157.20.183.142:9333` when binding `0.0.0.0:9333`).
        #[arg(long)]
        advertise: Option<String>,
        /// Initial peer node address(es) to sync from on startup.
        #[arg(long = "peer")]
        peers: Vec<String>,
    },
    /// Interact with a running QuantaCore peer over encrypted P2P.
    Peer {
        #[command(subcommand)]
        action: PeerAction,
    },
    /// Benchmark mainnet 64 MiB Argon2id PoW on this CPU and recommend initial_bits.
    Bench {
        /// Number of CPU threads to benchmark (defaults to half of logical cores, min 1).
        #[arg(long)]
        threads: Option<usize>,
        /// Number of Argon2id hashes per thread.
        #[arg(long, default_value_t = 4)]
        samples: u64,
    },
    /// Run the built-in dark-mode Web Block Explorer & JSON REST API.
    Explorer {
        /// Blockchain data directory (use a separate dir when `--peer` is set alongside a node).
        #[arg(long, default_value = "./data")]
        data_dir: PathBuf,
        /// HTTP bind address.
        #[arg(long, default_value = "127.0.0.1:8080")]
        bind: String,
        /// Optional P2P peer to live-sync from (e.g. `127.0.0.1:9333` on a VPS running `quantacore node`).
        #[arg(long)]
        peer: Option<String>,
        /// Network used when initializing a fresh mirror data directory with `--peer`.
        #[arg(long, value_enum, default_value_t = CliNetwork::Mainnet)]
        network: CliNetwork,
    },
    /// Run the built-in lightweight HTTP Mining Pool server & Web/Mobile Miner dashboard.
    Pool {
        /// Pool data directory (use a separate dir alongside a running node).
        #[arg(long, default_value = "./pool-data")]
        data_dir: PathBuf,
        /// HTTP bind address for the pool dashboard & API.
        #[arg(long, default_value = "0.0.0.0:8088")]
        bind: String,
        /// Running P2P node address to sync from and broadcast found blocks to.
        #[arg(long, default_value = "127.0.0.1:9333")]
        peer: String,
        /// Pool operator `qcr1...` address that receives block coinbase rewards.
        #[arg(long)]
        pool_address: String,
        /// Network profile.
        #[arg(long, value_enum, default_value_t = CliNetwork::Mainnet)]
        network: CliNetwork,
        /// Pool operator fee percentage (0.0 - 20.0).
        #[arg(long, default_value_t = 1.0)]
        fee_pct: f64,
        /// How many times easier shares are than real block difficulty (e.g. 16 = 16x easier).
        #[arg(long, default_value_t = 16)]
        share_factor: u64,
        /// Optional secret token required for `POST /api/pool/mark-paid` to deduct paid payouts.
        #[arg(long)]
        admin_token: Option<String>,
    },
    /// Mine QCR on a remote HTTP/HTTPS mining pool (headless 24x7 CLI, no browser needed).
    PoolMine {
        /// Pool base URL (e.g. `https://pool.quantacore.live`).
        #[arg(long, default_value = "https://pool.quantacore.live")]
        pool: String,
        /// Your `qcr1...` payout wallet address.
        #[arg(long)]
        address: String,
        /// Number of CPU worker threads (defaults to half of logical cores, min 1).
        #[arg(long)]
        threads: Option<usize>,
    },
    /// Run the built-in rate-limited HTTP Mini Faucet (`/faucet`, funded by a separate wallet).
    Faucet {
        /// Faucet data directory (use a separate dir alongside a running node).
        #[arg(long, default_value = "./faucet-data")]
        data_dir: PathBuf,
        /// HTTP bind address (keep on loopback behind Caddy!).
        #[arg(long, default_value = "127.0.0.1:8090")]
        bind: String,
        /// Running P2P node address to sync from and broadcast faucet transactions to.
        #[arg(long, default_value = "127.0.0.1:9333")]
        peer: String,
        /// Dedicated low-balance faucet wallet JSON path.
        #[arg(long, default_value = "./faucet-wallet.json")]
        wallet: PathBuf,
        /// Optional wallet password (prefer `FAUCET_WALLET_PASSWORD` env var for systemd).
        #[arg(long)]
        password: Option<String>,
        /// Network profile.
        #[arg(long, value_enum, default_value_t = CliNetwork::Mainnet)]
        network: CliNetwork,
        /// Amount dispensed per welcome claim (QCR).
        #[arg(long, default_value = "10")]
        claim_qcr: String,
        /// Maximum total dispensed per UTC day (QCR).
        #[arg(long, default_value = "250")]
        daily_cap_qcr: String,
        /// Network fee per faucet transaction (QCR).
        #[arg(long, default_value = "0.01")]
        fee_qcr: String,
    },
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CliAlgo {
    #[value(name = "ml-dsa-65")]
    MlDsa65,
    #[value(name = "slh-dsa")]
    SlhDsa,
}

impl CliAlgo {
    fn algo_id(self) -> u8 {
        match self {
            CliAlgo::MlDsa65 => ALGO_ML_DSA_65,
            CliAlgo::SlhDsa => ALGO_SLH_DSA_SHAKE_128F,
        }
    }
}

#[derive(Subcommand)]
enum WalletAction {
    /// Generate a new encrypted post-quantum wallet (`ML-DSA-65` or `SLH-DSA`).
    New {
        /// Output wallet JSON path.
        #[arg(long, default_value = "./wallet.json")]
        out: PathBuf,
        /// Optional password (if omitted, you will be prompted securely).
        #[arg(long)]
        password: Option<String>,
        /// Signature algorithm (`ml-dsa-65` default, `slh-dsa` hash-based backup).
        #[arg(long, value_enum, default_value_t = CliAlgo::MlDsa65)]
        algo: CliAlgo,
        /// Generate a 24-word BIP-39 recovery seed phrase.
        #[arg(long, default_value_t = false)]
        mnemonic: bool,
    },
    /// Restore an encrypted post-quantum wallet from a 24-word BIP-39 seed phrase.
    Restore {
        /// Output wallet JSON path.
        #[arg(long, default_value = "./wallet.json")]
        out: PathBuf,
        /// 24-word BIP-39 recovery phrase.
        #[arg(long)]
        mnemonic: String,
        /// Optional password (if omitted, you will be prompted securely).
        #[arg(long)]
        password: Option<String>,
        /// Signature algorithm used when creating the wallet.
        #[arg(long, value_enum, default_value_t = CliAlgo::MlDsa65)]
        algo: CliAlgo,
    },
    /// Show the public `qcr1...` address of a wallet (no password required).
    Address {
        #[arg(long, default_value = "./wallet.json")]
        wallet: PathBuf,
    },
    /// Check confirmed/spendable and immature balance for a wallet.
    Balance {
        #[arg(long, default_value = "./wallet.json")]
        wallet: PathBuf,
        #[arg(long, default_value = "./data")]
        data_dir: PathBuf,
    },
    /// Consolidate up to `--max-inputs` small spendable UTXOs into **1** single UTXO back to yourself.
    Consolidate {
        #[arg(long, default_value = "./wallet.json")]
        wallet: PathBuf,
        #[arg(long, default_value = "./data")]
        data_dir: PathBuf,
        /// Max number of smallest spendable UTXOs to merge in one tx (2..=300, default 200).
        #[arg(long, default_value_t = 200)]
        max_inputs: usize,
        /// Network fee (QCR).
        #[arg(long, default_value = "0.01")]
        fee: String,
        #[arg(long)]
        password: Option<String>,
        /// Optional peer node address(es) to broadcast the consolidation tx to.
        #[arg(long = "peer")]
        peers: Vec<String>,
    },
}

#[derive(Subcommand)]
enum ChainAction {
    /// Initialize a new blockchain directory with the deterministic genesis block.
    Init {
        #[arg(long, default_value = "./data")]
        data_dir: PathBuf,
        #[arg(long, value_enum, default_value_t = CliNetwork::Devnet)]
        network: CliNetwork,
    },
    /// Display current blockchain height, tip hash, supply, and mempool stats.
    Status {
        #[arg(long, default_value = "./data")]
        data_dir: PathBuf,
    },
    /// Re-verify every block from genesis (PoW + Merkle + ML-DSA-65 + 10B cap).
    Verify {
        #[arg(long, default_value = "./data")]
        data_dir: PathBuf,
    },
}

#[derive(Subcommand)]
enum TxAction {
    /// Sign (ML-DSA-65) and submit a QCR transfer to the mempool.
    Send {
        #[arg(long, default_value = "./wallet.json")]
        wallet: PathBuf,
        #[arg(long)]
        to: String,
        #[arg(long)]
        amount: String,
        #[arg(long, default_value = "0.01")]
        fee: String,
        #[arg(long, default_value = "./data")]
        data_dir: PathBuf,
        #[arg(long)]
        password: Option<String>,
        /// Optional peer node address(es) to broadcast the signed transaction to.
        #[arg(long = "peer")]
        peers: Vec<String>,
    },
    /// Pay multiple recipients in a **single** multi-output signed transaction (pool batch payout).
    SendBatch {
        #[arg(long, default_value = "./wallet.json")]
        wallet: PathBuf,
        /// JSON file containing an array of `{ "to": "qcr1...", "amount_qcr": "123.45" }` entries.
        #[arg(long)]
        file: PathBuf,
        #[arg(long, default_value = "0.01")]
        fee: String,
        #[arg(long, default_value = "./data")]
        data_dir: PathBuf,
        #[arg(long)]
        password: Option<String>,
        /// Optional peer node address(es) to broadcast the signed batch transaction to.
        #[arg(long = "peer")]
        peers: Vec<String>,
    },
}

#[derive(Subcommand)]
enum PeerAction {
    /// Query a peer's height, tip hash, and supply over `X25519 + ML-KEM-768`.
    Status {
        #[arg(long)]
        addr: String,
        #[arg(long, value_enum, default_value_t = CliNetwork::Devnet)]
        network: CliNetwork,
    },
    /// Download and verify missing blocks (or reorg onto a heavier valid fork) from a peer node.
    Sync {
        #[arg(long)]
        addr: String,
        #[arg(long, default_value = "./data")]
        data_dir: PathBuf,
    },
    /// List peers discovered by a running node over `X25519 + ML-KEM-768`.
    List {
        #[arg(long)]
        addr: String,
        #[arg(long, value_enum, default_value_t = CliNetwork::Devnet)]
        network: CliNetwork,
    },
}

fn prompt_password(prompt: &str) -> Result<String> {
    let pw = rpassword::prompt_password(prompt).context("failed to read password")?;
    if pw.is_empty() {
        bail!("password cannot be empty");
    }
    Ok(pw)
}

fn main() -> Result<()> {
    let cli = Cli::parse();

    match cli.command {
        Commands::Spec => {
            println!("=== {COIN_NAME} ({COIN_TICKER}) Protocol Specification ===");
            println!("Max Supply         : {} {COIN_TICKER}", format_qcr(MAX_SUPPLY));
            println!("Target Block Time  : {TARGET_BLOCK_TIME_SECS} seconds");
            println!(
                "Initial Reward     : {} {COIN_TICKER}",
                format_qcr(INITIAL_BLOCK_REWARD)
            );
            println!("Halving Interval   : {HALVING_INTERVAL} blocks (~3.8 years)");
            println!("Difficulty Retarget: every {RETARGET_INTERVAL} blocks (clamped 0.25x..4x)");
            println!(
                "Signatures         : ML-DSA-65 (FIPS 204, 0x{ALGO_ML_DSA_65:02x}, pk={ML_DSA_65_PK_LEN}B, sig={ML_DSA_65_SIG_LEN}B)"
            );
            println!(
                "Backup Signatures  : SLH-DSA-SHAKE-128f (FIPS 205, 0x{ALGO_SLH_DSA_SHAKE_128F:02x}, pk={SLH_DSA_PK_LEN}B, sig={SLH_DSA_SIG_LEN}B)"
            );
            println!("Seed Recovery      : BIP-39 24-word mnemonic phrase");
            println!("Hashing / Merkle   : BLAKE3 (256-bit, domain-separated)");
            println!("Addresses          : Bech32m qcr1... (versioned & crypto-agile)");
            println!("Wallet Encryption  : Argon2id (64 MiB, t=3) + ChaCha20-Poly1305");
            println!("CPU PoW            : Argon2id (mainnet: 64 MiB, devnet: 1 MiB)");
            println!("P2P Transport      : Hybrid X25519 + ML-KEM-768 (FIPS 203) + ChaCha20-Poly1305");
        }

        Commands::Wallet { action } => match action {
            WalletAction::New {
                out,
                password,
                algo,
                mnemonic,
            } => {
                if out.exists() {
                    bail!("wallet file '{}' already exists; refusing to overwrite", out.display());
                }
                let pw = match password {
                    Some(p) => p,
                    None => prompt_password("Set wallet password: ")?,
                };
                let algo_id = algo.algo_id();
                if mnemonic {
                    let (wallet, phrase) = Wallet::generate_with_mnemonic(algo_id)?;
                    wallet.save_encrypted(&out, &pw)?;
                    println!(
                        "Created encrypted {} wallet: {}",
                        algo_name(algo_id),
                        out.display()
                    );
                    println!("Address : {}", wallet.address());
                    println!("24-Word Recovery Phrase (WRITE DOWN OFFLINE & KEEP SECRET):");
                    println!("  {phrase}");
                } else {
                    let wallet = Wallet::generate_with_algo(algo_id)?;
                    wallet.save_encrypted(&out, &pw)?;
                    println!(
                        "Created encrypted {} wallet: {}",
                        algo_name(algo_id),
                        out.display()
                    );
                    println!("Address : {}", wallet.address());
                }
            }
            WalletAction::Restore {
                out,
                mnemonic,
                password,
                algo,
            } => {
                if out.exists() {
                    bail!("wallet file '{}' already exists; refusing to overwrite", out.display());
                }
                let pw = match password {
                    Some(p) => p,
                    None => prompt_password("Set wallet password: ")?,
                };
                let algo_id = algo.algo_id();
                let wallet = Wallet::restore_from_mnemonic(algo_id, &mnemonic)?;
                wallet.save_encrypted(&out, &pw)?;
                println!(
                    "Restored encrypted {} wallet: {}",
                    algo_name(algo_id),
                    out.display()
                );
                println!("Address : {}", wallet.address());
            }
            WalletAction::Address { wallet } => {
                let addr = Wallet::read_address_only(&wallet)?;
                println!("{addr}");
            }
            WalletAction::Balance { wallet, data_dir } => {
                let addr = Wallet::read_address_only(&wallet)?;
                let chain = Blockchain::load(&data_dir, None)?;
                let bal = chain.balance_of(&addr);
                let s = chain.utxo_summary_of(&addr);
                println!("Address   : {addr}");
                println!("Network   : {}", chain.network);
                println!("Height    : {}", chain.height());
                println!("Spendable : {} {COIN_TICKER}", format_qcr(bal.spendable));
                println!("Immature  : {} {COIN_TICKER}", format_qcr(bal.immature));
                println!("UTXOs     : {} (spendable: {}, immature: {})", bal.utxo_count, s.spendable_count, s.immature_count);
                println!("Notes Breakdown:");
                println!("  <= 100 QCR       : {:>4} note(s) | {} {COIN_TICKER}", s.le_100_count, format_qcr(s.le_100_quanta));
                println!("  100 - 2,500 QCR  : {:>4} note(s) | {} {COIN_TICKER}", s.le_2500_count, format_qcr(s.le_2500_quanta));
                println!("  2,500 - 50k QCR  : {:>4} note(s) | {} {COIN_TICKER}", s.le_50k_count, format_qcr(s.le_50k_quanta));
                println!("  > 50k QCR        : {:>4} note(s) | {} {COIN_TICKER}", s.gt_50k_count, format_qcr(s.gt_50k_quanta));
            }
            WalletAction::Consolidate {
                wallet,
                data_dir,
                max_inputs,
                fee,
                password,
                peers,
            } => {
                let pw = match password {
                    Some(p) => p,
                    None => rpassword::prompt_password("Wallet password: ")?,
                };
                let fee_q = parse_qcr(&fee).map_err(|e| anyhow::anyhow!(e))?;
                let w = Wallet::load_encrypted(&wallet, &pw)?;
                let mut chain = Blockchain::load(&data_dir, None)?;
                let (txid, merged, out_q) = chain.consolidate_utxos(&w, max_inputs, fee_q)?;
                println!("Consolidated {merged} small UTXO(s) -> 1 UTXO of {} {COIN_TICKER} (fee: {} {COIN_TICKER})", format_qcr(out_q), format_qcr(fee_q));
                println!("TxID : {}", hex::encode(txid));
                if !peers.is_empty() {
                    if let Some(tx) = chain.mempool.iter().find(|t| t.txid() == txid).cloned() {
                        for (p, outcome) in broadcast_tx(&peers, chain.network, &tx) {
                            match outcome {
                                Ok(()) => println!("Broadcast to {p}: ACCEPTED"),
                                Err(e) => eprintln!("Broadcast to {p}: FAILED ({e})"),
                            }
                        }
                    }
                }
            }
        },

        Commands::Chain { action } => match action {
            ChainAction::Init { data_dir, network } => {
                let net: Network = network.into();
                let chain = Blockchain::init(&data_dir, net)?;
                println!("Initialized {COIN_NAME} ({net}) at {}", data_dir.display());
                println!("Genesis Hash : {}", hex::encode(chain.tip().hash()));
                println!("Max Supply   : {} {COIN_TICKER}", format_qcr(MAX_SUPPLY));
            }
            ChainAction::Status { data_dir } => {
                let chain = Blockchain::load(&data_dir, None)?;
                println!("Network       : {}", chain.network);
                println!("Height        : {}", chain.height());
                println!("Tip Hash      : {}", hex::encode(chain.tip().hash()));
                println!("Difficulty    : 0x{:08x}", chain.tip().header.bits);
                println!("Total Issued  : {} {COIN_TICKER}", format_qcr(chain.total_issued));
                println!("Max Supply    : {} {COIN_TICKER}", format_qcr(MAX_SUPPLY));
                println!("UTXO Count    : {}", chain.utxos.len());
                println!("Mempool Txs   : {}", chain.mempool.len());
            }
            ChainAction::Verify { data_dir } => {
                let chain = Blockchain::load(&data_dir, None)?;
                chain.verify_full_chain()?;
                println!(
                    "OK: Verified all {} blocks (height 0..={}) on {} — PoW, Merkle roots, ML-DSA-65 signatures, and 10B supply cap valid.",
                    chain.blocks.len(),
                    chain.height(),
                    chain.network
                );
            }
        },

        Commands::Mine {
            wallet,
            data_dir,
            blocks,
            threads,
            peers,
            allow_solo_seed,
        } => {
            let miner_addr = Wallet::read_address_only(&wallet)?;
            let mut chain = Blockchain::load(&data_dir, None)?;
            let default_threads = std::thread::available_parallelism()
                .map(|n| (n.get() / 2).max(1))
                .unwrap_or(1);
            let workers = threads.unwrap_or(default_threads).max(1);

            // Mainnet safety gate: require live peer, matching network + genesis hash, and sync first.
            let require_peer = chain.network == Network::Mainnet && !allow_solo_seed;
            if require_peer && peers.is_empty() {
                bail!(
                    "Mainnet mining requires at least one --peer <host:port> connection (to verify genesis hash, network ID, and sync). On devnet, offline mining works directly. Use --allow-solo-seed only when bootstrapping the very first mainnet seed."
                );
            }

            if require_peer {
                println!(
                    "Running full local chain verification (PoW, Merkle, PQC sigs, 10B cap) across {} block(s)...",
                    chain.blocks.len()
                );
                chain
                    .verify_full_chain()
                    .context("local chain failed full verification; refusing to mine on mainnet")?;
                println!("Verifying network & genesis hash across {} peer(s)...", peers.len());
                let (active, st, synced, reorged) = verify_any_peer_and_sync(&mut chain, &peers)
                    .context("mainnet peer check failed across all configured peers; refusing to mine offline")?;
                println!(
                    "Peer OK ({active}): net={} | genesis={}... | synced={synced} | reorged={reorged} | height={}",
                    st.network,
                    &hex::encode(st.genesis_hash)[..12],
                    chain.height()
                );
            }

            println!(
                "Starting {COIN_NAME} CPU miner on {} ({workers} thread(s)) -> {miner_addr}",
                chain.network
            );

            let mut mined = 0u64;
            while blocks == 0 || mined < blocks {
                if require_peer {
                    // Pause cleanly if all peers disconnect or re-sync if our chain fell behind.
                    match verify_any_peer_and_sync(&mut chain, &peers) {
                        Ok((active, _, synced, reorged)) => {
                            if reorged {
                                println!(
                                    "Chain updated via heavier valid fork from {active} (height={}); resuming.",
                                    chain.height()
                                );
                            } else if synced > 0 {
                                println!(
                                    "Local chain was stale; synced {synced} block(s) from {active} (height={}).",
                                    chain.height()
                                );
                            }
                        }
                        Err(e) => {
                            bail!("Pausing mainnet mining — all peers unreachable or invalid: {e}");
                        }
                    }
                }

                let _ = chain.refresh_mempool();
                let template = chain.create_block_template(miner_addr);
                let target_height = template.header.height;
                let tx_count = template.transactions.len();
                let res = mine_block(template, chain.network, workers);
                let block_hash = hex::encode(res.block.hash());
                let nonce = res.block.header.nonce;
                let mined_block = res.block.clone();

                // When connected to peers on mainnet, confirm acceptance BEFORE committing locally
                // so losing a PoW race never traps this miner on a stale local fork.
                if require_peer {
                    let seed = &peers[0];
                    let rejected = broadcast_block(std::slice::from_ref(seed), chain.network, &mined_block)
                        .into_iter()
                        .find_map(|(p, r)| r.err().map(|e| (p, e)));
                    if let Some((p, err_msg)) = rejected {
                        println!(
                            "Stale/rejected block #{target_height} by {p} ({err_msg}) — discarding & syncing..."
                        );
                        let _ = sync_from_peer(&mut chain, &p);
                        continue;
                    }
                }

                chain.add_block(res.block)?;
                mined += 1;
                println!(
                    "Mined block #{target_height} | txs={tx_count} | nonce={nonce} | hashes={} | {:.2} H/s | {:.2}s | hash={}",
                    res.hashes,
                    res.hashrate_hps,
                    res.elapsed_secs,
                    &block_hash[..16]
                );
                if !require_peer && !peers.is_empty() {
                    for (peer, outcome) in broadcast_block(&peers, chain.network, &mined_block) {
                        match outcome {
                            Ok(()) => println!("  -> broadcast block #{target_height} to {peer}: OK"),
                            Err(e) => eprintln!("  -> broadcast block #{target_height} to {peer} failed: {e}"),
                        }
                    }
                }
            }
            println!(
                "Done. Total issued: {} {COIN_TICKER}",
                format_qcr(chain.total_issued)
            );
        }

        Commands::Tx { action } => match action {
            TxAction::Send {
                wallet,
                to,
                amount,
                fee,
                data_dir,
                password,
                peers,
            } => {
                let to_addr = Address::decode(&to)?;
                let amount_quanta = parse_qcr(&amount).map_err(|e| anyhow::anyhow!(e))?;
                let fee_quanta = parse_qcr(&fee).map_err(|e| anyhow::anyhow!(e))?;
                let pw = match password {
                    Some(p) => p,
                    None => prompt_password("Wallet password: ")?,
                };
                let unlocked = Wallet::load_encrypted(&wallet, &pw)?;
                let mut chain = Blockchain::load(&data_dir, None)?;
                let txid = chain.create_and_submit_tx(&unlocked, to_addr, amount_quanta, fee_quanta)?;
                println!("Signed (ML-DSA-65) and added to mempool!");
                println!("TxID   : {}", hex::encode(txid));
                println!("To     : {to_addr}");
                println!("Amount : {} {COIN_TICKER}", format_qcr(amount_quanta));
                println!("Fee    : {} {COIN_TICKER}", format_qcr(fee_quanta));
                if !peers.is_empty() {
                    if let Some(tx) = chain.mempool.iter().find(|t| t.txid() == txid) {
                        for (peer, outcome) in broadcast_tx(&peers, chain.network, tx) {
                            match outcome {
                                Ok(()) => println!("  -> broadcast tx to {peer}: OK"),
                                Err(e) => eprintln!("  -> broadcast tx to {peer} failed: {e}"),
                            }
                        }
                    }
                }
                println!("Run `quantacore mine --wallet <miner_wallet> --data-dir {}` to confirm it.", data_dir.display());
            }
            TxAction::SendBatch {
                wallet,
                file,
                fee,
                data_dir,
                password,
                peers,
            } => {
                #[derive(serde::Deserialize)]
                struct BatchRecipient {
                    to: String,
                    amount_qcr: String,
                }
                let raw = std::fs::read_to_string(&file)
                    .with_context(|| format!("failed to read batch file {}", file.display()))?;
                let entries: Vec<BatchRecipient> = serde_json::from_str(&raw)
                    .context("invalid batch JSON (expected array of {to, amount_qcr})")?;
                if entries.is_empty() {
                    bail!("batch file contains no recipients");
                }
                let mut recipients = Vec::with_capacity(entries.len());
                let mut total_amt = 0u64;
                for e in &entries {
                    let addr = Address::decode(&e.to)?;
                    let amt = parse_qcr(&e.amount_qcr).map_err(|err| anyhow::anyhow!(err))?;
                    total_amt = total_amt
                        .checked_add(amt)
                        .ok_or_else(|| anyhow::anyhow!("batch amount overflow"))?;
                    recipients.push((addr, amt));
                }
                let fee_quanta = parse_qcr(&fee).map_err(|e| anyhow::anyhow!(e))?;
                let pw = match password {
                    Some(p) => p,
                    None => prompt_password("Wallet password: ")?,
                };
                let unlocked = Wallet::load_encrypted(&wallet, &pw)?;
                let mut chain = Blockchain::load(&data_dir, None)?;
                let txid =
                    chain.create_and_submit_batch_tx(&unlocked, &recipients, fee_quanta)?;
                println!("Batch signed and submitted ({} recipients)!", recipients.len());
                println!("TxID   : {}", hex::encode(txid));
                println!("Total  : {} {COIN_TICKER}", format_qcr(total_amt));
                println!("Fee    : {} {COIN_TICKER}", format_qcr(fee_quanta));
                if !peers.is_empty() {
                    if let Some(tx) = chain.mempool.iter().find(|t| t.txid() == txid) {
                        for (peer, outcome) in broadcast_tx(&peers, chain.network, tx) {
                            match outcome {
                                Ok(()) => println!("  -> broadcast tx to {peer}: OK"),
                                Err(e) => eprintln!("  -> broadcast tx to {peer} failed: {e}"),
                            }
                        }
                    }
                }
            }
        },

        Commands::Node {
            data_dir,
            bind,
            advertise,
            peers,
        } => {
            let chain = Blockchain::load(&data_dir, None)?;
            run_node(chain, &bind, &peers, advertise.as_deref())?;
        }

        Commands::Peer { action } => match action {
            PeerAction::Status { addr, network } => {
                let net: Network = network.into();
                let st = fetch_peer_status(&addr, net)?;
                println!("Peer          : {addr}");
                println!("Network       : {}", st.network);
                println!("Height        : {}", st.height);
                println!("Tip Hash      : {}", hex::encode(st.tip_hash));
                println!("Total Work    : {}", st.total_work);
                println!("Total Issued  : {} {COIN_TICKER}", format_qcr(st.total_issued));
                println!("Mempool Txs   : {}", st.mempool_len);
                println!("Known Peers   : {}", st.peer_count);
            }
            PeerAction::Sync { addr, data_dir } => {
                let mut chain = Blockchain::load(&data_dir, None)?;
                let (synced, reorged) = sync_from_peer(&mut chain, &addr)?;
                if reorged {
                    println!(
                        "Reorganized onto heavier valid chain from {addr} ({synced} blocks, local height={}, total issued={} {COIN_TICKER})",
                        chain.height(),
                        format_qcr(chain.total_issued)
                    );
                } else {
                    println!(
                        "Synced {synced} block(s) from {addr} (local height={}, total issued={} {COIN_TICKER})",
                        chain.height(),
                        format_qcr(chain.total_issued)
                    );
                }
            }
            PeerAction::List { addr, network } => {
                let net: Network = network.into();
                let peers = fetch_peer_list(&addr, net)?;
                if peers.is_empty() {
                    println!("No peers known by {addr}");
                } else {
                    println!("Peers known by {addr} ({}):", peers.len());
                    for p in peers {
                        println!("  - {p}");
                    }
                }
            }
        },

        Commands::Bench { threads, samples } => {
            let default_threads = std::thread::available_parallelism()
                .map(|n| (n.get() / 2).max(1))
                .unwrap_or(1);
            let workers = threads.unwrap_or(default_threads).max(1);
            let per_thread = samples.max(1);

            println!(
                "Benchmarking mainnet Argon2id PoW (64 MiB, t=1, p=1) on {workers} thread(s) x {per_thread} hash(es)..."
            );
            let start = std::time::Instant::now();
            std::thread::scope(|scope| {
                for tid in 0..workers {
                    scope.spawn(move || {
                        for i in 0..per_thread {
                            let mut hdr = [0u8; 96];
                            hdr[0..8].copy_from_slice(&(tid as u64).to_le_bytes());
                            hdr[8..16].copy_from_slice(&i.to_le_bytes());
                            let _ = pow_hash(&hdr, Network::Mainnet);
                        }
                    });
                }
            });
            let elapsed = start.elapsed().as_secs_f64().max(0.0001);
            let total_hashes = (workers as u64) * per_thread;
            let hps = total_hashes as f64 / elapsed;
            let expected_hashes_per_block = (hps * TARGET_BLOCK_TIME_SECS as f64).max(1.0);

            // target = 2^256 / expected_hashes_per_block
            let log2_target = (256.0 - expected_hashes_per_block.log2()).clamp(1.0, 255.999);
            let exp_bytes = (log2_target / 8.0).ceil() as usize; // 1..=32
            let top_bits = log2_target - ((exp_bytes - 1) as f64 * 8.0); // (0, 8]
            let lead_byte = 2.0_f64.powf(top_bits).round().clamp(1.0, 255.0) as u8;
            let mut target = [0u8; 32];
            let lead_idx = 32 - exp_bytes;
            target[lead_idx] = lead_byte;
            for b in target.iter_mut().skip(lead_idx + 1) {
                *b = 0xff;
            }
            let rec_bits = target_to_bits(&target);

            println!("Total hashes : {total_hashes}");
            println!("Elapsed      : {elapsed:.2}s");
            println!("Hashrate     : {hps:.2} H/s");
            println!("Target 60s   : ~{expected_hashes_per_block:.0} hashes/block");
            println!("Recommended  : initial_bits = 0x{rec_bits:08x} (current mainnet: 0x{:08x})", Network::Mainnet.initial_bits());
        }

        Commands::Explorer {
            data_dir,
            bind,
            peer,
            network,
        } => {
            run_explorer(&data_dir, &bind, peer.as_deref(), network.into())?;
        }

        Commands::Pool {
            data_dir,
            bind,
            peer,
            pool_address,
            network,
            fee_pct,
            share_factor,
            admin_token,
        } => {
            quantacore::pool::run_pool(
                &data_dir,
                &bind,
                &peer,
                &pool_address,
                network.into(),
                fee_pct,
                share_factor,
                admin_token,
            )?;
        }

        Commands::PoolMine {
            pool,
            address,
            threads,
        } => {
            quantacore::pool::run_pool_miner(&pool, &address, threads)?;
        }

        Commands::Faucet {
            data_dir,
            bind,
            peer,
            wallet,
            password,
            network,
            claim_qcr,
            daily_cap_qcr,
            fee_qcr,
        } => {
            let pw = match password.or_else(|| std::env::var("FAUCET_WALLET_PASSWORD").ok()) {
                Some(p) if !p.is_empty() => p,
                _ => rpassword::prompt_password("Faucet wallet password: ")?,
            };
            quantacore::faucet::run_faucet(
                &data_dir,
                &bind,
                &peer,
                &wallet,
                &pw,
                network.into(),
                &claim_qcr,
                &daily_cap_qcr,
                &fee_qcr,
            )?;
        }
    }

    Ok(())
}
