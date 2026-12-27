# QuantaCore (`QCR`) — Protocol Specification v0.8.0

## 1. Overview
**QuantaCore (`QCR`)** is a post-quantum, CPU-minable UTXO cryptocurrency written in **Rust**, designed to run and mine natively on standard Windows PCs while defending against both classical and quantum adversaries.

* **Repository:** https://github.com/vinodsinghmylifeview-png/quantacore
* **Live Block Explorer (HTTPS):** https://quantacore.live
* **Official Seed Node:** `157.20.183.142:9333` (`fktyf.vps.hosterdaddy.net`)

> **Security Notice:** QuantaCore (`v0.8.0`) is an **early community beta** with 25/25 passing unit and adversarial integration tests. It uses NIST-standardized post-quantum cryptography (`ML-DSA-65`, `SLH-DSA`, `ML-KEM-768`), BLAKE3 hashing, Argon2id memory-hard PoW, and encrypted wallets — however, it must undergo an independent third-party security audit before carrying significant real economic value.

---

## 2. Core Consensus Parameters

| Parameter | Value | Notes |
| :--- | :--- | :--- |
| **Name** | QuantaCore | |
| **Ticker** | `QCR` | |
| **Smallest Unit** | `quanta` | `1 QCR = 100,000,000 quanta` (8 decimals) |
| **Max Supply** | `10,000,000,000 QCR` | `1,000,000,000,000,000,000 quanta` (hard-capped, checked `u64`) |
| **Premine** | `0 QCR` (spendable) | Genesis reward is sent to a deterministic unspendable burn address |
| **Target Block Time** | `60 seconds` | Calibrated `mainnet` launch difficulty: `0x1f24ffff` |
| **Initial Block Reward** | `2,500 QCR` | `250,000,000,000 quanta` |
| **Halving Interval** | `2,000,000 blocks` | ~3.8 years at 60s/block |
| **Coinbase Maturity** | `100 blocks` (`mainnet`) / `2 blocks` (`devnet`) | Prevents spending reorged rewards |
| **Difficulty Retarget** | Every `10 blocks` (clamped `0.25×` to `4×`) | Exact interval math: `9` intervals at height `10` (`540s`), `10` intervals at height `20, 30, ...` (`600s`) |
| **Timestamp Validation** | `>= prev`, `>= MTP-11`, `<= now + 120s` | Median Time Past prevents timestamp manipulation |
| **Max Reorg Depth** | `100 blocks` | Rejects deep competing forks while allowing initial sync from height `0` |
| **Max Block Size / Txs** | `2.5 MiB` / `500 txs` | Keeps worst-case `SLH-DSA` blocks below the `8 MiB` P2P frame limit |
| **Max Tx Size** | `2 MiB` | Supports multi-input `ML-DSA-65` transactions |
| **Mempool Limits** | `1,000 txs` / `32 MiB` | Anti-spam capacity limits |
| **Min Relay Fee** | `1,000 quanta` (`0.00001000 QCR`) | Blocks zero-fee spam |
| **Ledger Model** | UTXO | Minimal attack surface, easy to audit |

---

## 3. Official Genesis Hashes (Runtime-Enforced)

| Network | Genesis Block Hash (`Block #0`) | Default Seed Node |
| :--- | :--- | :--- |
| **`mainnet`** | `a69abe1ebd0b132cfcb0d8c50624297eff86be38c6280015605f23f386aa3b14` | `157.20.183.142:9333` |
| **`devnet`** | `775830bdde75e691c14878da2768e19c40623d0312a23be90b8dc9a9b0585970` | *(local)* |

Verified both in `tests` (`block::tests::genesis_hashes_match_locked_constants`) and at runtime inside `Blockchain::apply_genesis()`.

---

## 4. Post-Quantum Cryptography Stack

| Component | Algorithm | Standard / Role |
| :--- | :--- | :--- |
| **Primary Signatures (`0x01`)** | **ML-DSA-65** (Dilithium3) | **NIST FIPS 204** — lattice-based (`pk=1,952B`, `sig=3,309B`) |
| **Backup Signatures (`0x02`)** | **SLH-DSA-SHAKE-128f** | **NIST FIPS 205** — pure hash-based backup (`pk=32B`, `sig=17,088B`) |
| **Hashing / Pre-hash / Merkle** | **BLAKE3** (256-bit) | Domain-separated quantum-resistant symmetric hash |
| **Address Encoding** | Versioned `qcr1` + Bech32m | `[algo_id: 1B][blake3("QCR-ADDR-v1" \|\| algo_id \|\| pubkey)[0..20]]` |
| **P2P Key Exchange** | **X25519 + ML-KEM-768** | Hybrid classical + **NIST FIPS 203** KEM |
| **P2P Framing** | **ChaCha20-Poly1305** | Strict directional 64-bit counter nonces, `8 MiB` frame cap |
| **Wallet Encryption** | **Argon2id** (`64 MiB`, `t=3`) + **ChaCha20-Poly1305** | AEAD keystore on disk with `zeroize` memory cleanup |
| **Seed Recovery** | **BIP-39 24-word mnemonic** | Deterministic recovery for both `ML-DSA-65` and `SLH-DSA` |

---

## 5. CPU-Friendly Proof-of-Work (`Argon2id`)
1. Serialize the block header (`version`, `height`, `prev_hash`, `merkle_root`, `timestamp`, `bits`, `nonce`).
2. Pre-hash with `BLAKE3` (`"QCR-POW-PRE-v1"`).
3. Compute `Argon2id(prehash, salt = "QuantaCore-QCR-PoW!" || network_id, mem_kib, time_cost=1, lanes=1)`.
4. Valid if `pow_hash <= target(bits)`.

**Network profiles:**
* `mainnet`: **`65,536 KiB` (64 MiB)**, `t=1`, `p=1`, `initial_bits = 0x1f24ffff`, `pow_limit_bits = 0x1fffffff`.
* `devnet`: **`1,024 KiB` (1 MiB)**, `t=1`, `p=1`, `initial_bits = 0x200fffff`, `pow_limit_bits = 0x207fffff`.

---

## 6. Transaction & Consensus Rules
* `version: u16` — must equal `TX_VERSION` (`1`).
* **Signing digest:** `BLAKE3("QCR-TX-SIG-v1")` over canonical fields with signatures & public keys cleared.
* **TxID:** `BLAKE3("QCR-TX-ID-v1")` over canonical transaction serialization.
* At most one coinbase transaction per block (index `0`).
* Coinbase output sum `<= block_reward(height, total_issued) + sum(fees)`; total issuance never exceeds `MAX_SUPPLY`.
* Every non-coinbase input must spend an existing, unspent, mature UTXO with matching `algo_id` and `pubkey_hash`, and pass PQC signature verification.
* No duplicate inputs within a tx, block, or mempool; `sum(inputs) >= sum(outputs)` and fee `>= MIN_RELAY_FEE` to enter mempool.

---

## 7. Storage, P2P & Mining Safety
* **Storage:** Embedded crash-safe ACID binary database **`redb`** + **`bincode`** (`chain.redb`), with O(1) incremental `append_block()` and `put_mempool_tx()` writes.
* **P2P Networking:**
  * Encrypted `X25519 + ML-KEM-768` transport with `--advertise <public_ip:port>` and strict `SocketAddr` validation.
  * Automatic peer discovery (`Announce`, `GetPeers`, `Peers`) persisted to `peers.json`.
  * Bounded FIFO `SeenCache` for loop-free gossip relay.
  * Per-IP rate limiting (`20 conns / 10s`) and misbehavior banning (`100 pts` → `10 min`; clean probe EOFs and stale PoW race blocks are not penalized).
  * Strict `total_work` parsing and incomplete-sync rejection (`IncompleteSync`).
* **Mainnet Mining Safety Gates:**
  * Requires at least one live peer (unless `--allow-solo-seed` is explicitly set for initial bootstrap).
  * Runs full `verify_full_chain()` once before mining starts.
  * Verifies `network` and `genesis_hash` across configured peers (with multi-peer fallback).
  * Confirms mined blocks with peer **before** committing locally (prevents stale local forks).
  * Automatically refreshes mempool from `chain.redb` before every new block template without stopping mining.
  * Pauses cleanly if all peers become unreachable.

---

## 8. Explorer & Tooling
* **CLI (`quantacore`):** `spec`, `wallet` (`new`, `restore`, `address`, `balance`), `chain` (`init`, `status`, `verify`), `mine`, `tx send`, `node`, `peer` (`status`, `sync`, `list`), `bench`, `explorer`.
* **Desktop GUI (`quantacore-gui.exe`):** Dark-themed native Windows wallet, CPU miner, local node launcher, and Block Explorer with Tx details.
* **Web Block Explorer (`quantacore explorer`):** Built-in HTTPS-ready dashboard & JSON REST API (`/api/status`, `/api/blocks`, `/api/block/<h>`, `/api/miners`, `/api/address/<qcr1...>`, `/api/search/<q>`), supporting live `--peer` mirror mode.
* **CI:** Automated GitHub Actions Windows build and locked test suite (`.github/workflows/ci.yml`).
