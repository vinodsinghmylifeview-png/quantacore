# QuantaCore (`QCR`) — Protocol Specification v0.12.2

## 1. Overview
**QuantaCore (`QCR`)** is a post-quantum, CPU-minable UTXO cryptocurrency written in **Rust**, designed to run and mine natively on standard PCs and mobile devices (via pool) while defending against both classical and quantum adversaries.

* **Repository:** https://github.com/vinodsinghmylifeview-png/quantacore
* **Releases:** https://github.com/vinodsinghmylifeview-png/quantacore/releases/latest
* **Live Block Explorer (HTTPS):** https://quantacore.live
* **Mobile PWA Wallet:** https://quantacore.live/wallet
* **Mining Pool + Web Miner:** https://pool.quantacore.live
* **Official Seed Node:** `157.20.183.142:9333` (`fktyf.vps.hosterdaddy.net`)
* **BitcoinTalk `[ANN]`:** https://bitcointalk.org/index.php?topic=5604744
* **Telegram:** https://t.me/quantacore_qcr

> **Security Notice:** QuantaCore (`v0.12.2`) is an **early community mainnet beta** with passing unit and adversarial integration tests (29 core + 3 Android JNI tests). An **independent third-party security audit** has **not yet been performed** and is required before carrying significant real economic value.

---

## 2. Core Consensus Parameters

| Parameter | Value | Notes |
| :--- | :--- | :--- |
| **Name / Ticker** | QuantaCore / `QCR` | 8 decimals (`1 QCR = 100,000,000 quanta`) |
| **Max Supply** | `10,000,000,000 QCR` | `10^18 quanta` (hard-capped, checked `u64`) |
| **Premine** | `0 QCR` (spendable) | Genesis reward sent to deterministic unspendable burn address |
| **Target Block Time** | `60 seconds` | Calibrated `mainnet` launch difficulty: `0x1f24ffff` |
| **Initial Block Reward** | `2,500 QCR` | Halving every `2,000,000 blocks` (~3.8 years) |
| **Coinbase Maturity** | `100` (`mainnet`) / `2` (`devnet`) | Prevents spending reorged rewards |
| **Difficulty Retarget** | Every `10 blocks` (`0.25×`–`4×` clamp) | `9` intervals at height `10` (`540s`), `10` intervals at `>= 20` (`600s`) |
| **Retarget v2 Activation** | Height **`350`** (`RETARGET_V2_HEIGHT`) | 48-byte overflow-free `mul_div_u256_v2()` |
| **Timestamp Validation** | `>= prev`, `>= MTP-11`, `<= now + 120s` | Protects against timestamp manipulation |
| **Max Reorg Depth** | `100 blocks` | Rejects deep competing forks while allowing genesis sync |
| **Max Block Size / Txs** | `2.5 MiB` / `500 txs` | Keeps worst-case `SLH-DSA` blocks below `8 MiB` P2P frame limit |
| **Max Tx Size** | `2 MiB` | Supports multi-input `ML-DSA-65` transactions |
| **Mempool Limits** | `1,000 txs` / `32 MiB` | Anti-spam capacity limits |
| **Min Relay Fee** | `1,000 quanta` (`0.00001000 QCR`) | Blocks zero-fee spam |
| **Ledger Model** | UTXO | Stored in embedded ACID `redb` (`bincode`) |

---

## 3. Official Genesis Hashes (Runtime-Enforced)

| Network | Genesis Block Hash (`Block #0`) | Default Seed Node |
| :--- | :--- | :--- |
| **`mainnet`** | `a69abe1ebd0b132cfcb0d8c50624297eff86be38c6280015605f23f386aa3b14` | `157.20.183.142:9333` |
| **`devnet`** | `775830bdde75e691c14878da2768e19c40623d0312a23be90b8dc9a9b0585970` | *(local)* |

---

## 4. Post-Quantum Cryptography Stack

| Component | Algorithm | Standard / Role |
| :--- | :--- | :--- |
| **Primary Signatures (`0x01`)** | **ML-DSA-65** (Dilithium3) | **NIST FIPS 204** (`pk=1,952B`, `sig=3,309B`) |
| **Backup Signatures (`0x02`)** | **SLH-DSA-SHAKE-128f** | **NIST FIPS 205** (`pk=32B`, `sig=17,088B`) |
| **Hashing / Merkle / PoW Pre-hash** | **BLAKE3** (256-bit) | Domain-separated (`u32` LE length prefix) |
| **Addresses** | Bech32m `qcr1...` | `[algo_id: 1B][blake3("QCR-ADDR-v1" \|\| algo_id \|\| pubkey)[0..20]]` |
| **P2P Key Exchange** | **X25519 + ML-KEM-768** | Hybrid classical + **NIST FIPS 203** KEM |
| **P2P Framing** | **ChaCha20-Poly1305** | Directional 64-bit monotonic nonces, `8 MiB` frame cap |
| **Wallet Encryption** | **Argon2id + ChaCha20-Poly1305** | Desktop: `64 MiB, t=3`; Mobile: `8 MiB, t=2` (cross-compatible decrypt) |
| **Seed Recovery** | **BIP-39 24-word mnemonic** | Deterministic recovery across Desktop, Web WASM & Android |

---

## 5. CPU-Friendly Proof-of-Work (`Argon2id`)
1. Serialize 96-byte block header (`version`, `height`, `prev_hash`, `merkle_root`, `timestamp`, `bits`, `nonce`).
2. `prehash = domain_hash("QCR-POW-PRE-v1", &[&[network_id], header_bytes])`.
3. `Argon2id(prehash, salt = "QuantaCore-QCR-PoW!" || network_id, mem_kib, t=1, p=1)`.
4. Valid iff `pow_hash <= target(bits)`.

* `mainnet`: `65,536 KiB` (64 MiB), `t=1`, `p=1`, `initial_bits = 0x1f24ffff`, `pow_limit_bits = 0x1fffffff`.
* `devnet`: `1,024 KiB` (1 MiB), `t=1`, `p=1`, `initial_bits = 0x200fffff`, `pow_limit_bits = 0x207fffff`.

---

## 6. Networking, Pool & APIs
* **P2P Wire Messages:** `Ping`, `Pong`, `Announce`, `GetPeers`, `Peers`, `GetStatus`, `Status`, `GetBlocks`, `Blocks`, `NewBlock`, `NewTx`, `Ack`, `GetMempool`, `Mempool`.
* **Explorer REST API (`quantacore explorer`):** `/api/status`, `/api/blocks`, `/api/block/<h>`, `/api/miners`, `/api/richlist`, `/api/charts`, `/api/peers` (public IP + live TCP reachability filter), `/api/address/<qcr1...>`, `/api/utxos/<qcr1...>`, `POST /api/tx/submit`, `/api/search/<q>`.
* **Mining Pool REST API (`quantacore pool`):** `/api/pool/status`, `/api/pool/work`, `POST /api/pool/submit`, `/api/pool/miner/<qcr1...>`, `POST /api/pool/mark-paid` (requires `--admin-token`).
* **Deployment:** 1-command Ubuntu installer (`scripts/install-seed-node.sh`) & `docker-compose.yml`.

---

## 7. Client Applications
* **CLI (`quantacore`):** `spec`, `wallet`, `chain`, `mine`, `tx send`, `node`, `peer`, `bench`, `explorer`, `pool`.
* **Desktop GUI (`quantacore-gui.exe`):** Background sync with live progress bar, auto-retry mining, inline send status, block timestamps.
* **Web PWA Wallet (`wallet/`):** `341 KB` Rust WASM (`wasm-wallet/`), QR receive/scan, offline install.
* **Android App (`android-miner/`):** Kotlin + ARM64 Rust JNI, login/create/restore/import, 4 tabs (`Mining`, `Wallet`, `Send` QR scan, `Receive` QR), foreground service with charging-only & `38°C` thermal guard.
