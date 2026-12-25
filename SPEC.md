# QuantaCore (`QCR`) — Protocol Specification v0.1

## 1. Overview
**QuantaCore (`QCR`)** is a post-quantum, CPU-minable UTXO cryptocurrency written in **Rust**, designed to run and mine natively on standard Windows PCs while defending against both classical and quantum adversaries.

> **Security Notice:** This repository is a **v0.1 reference prototype & local testnet**. It uses real NIST-standardized post-quantum cryptography (`ML-DSA-65`, FIPS 204), BLAKE3 hashing, Argon2id memory-hard PoW, and encrypted wallets — however, it must undergo independent cryptographic auditing, peer review, and extended public testnet operation before carrying real economic value.

---

## 2. Core Parameters

| Parameter | Value | Notes |
| :--- | :--- | :--- |
| **Name** | QuantaCore | |
| **Ticker** | `QCR` | |
| **Smallest Unit** | `quanta` | `1 QCR = 100,000,000 quanta` (8 decimals) |
| **Max Supply** | `10,000,000,000 QCR` | `1,000,000,000,000,000,000 quanta` (hard cap in consensus) |
| **Target Block Time** | `60 seconds` | Balances UX responsiveness with low orphan rate for PQC blocks |
| **Initial Block Reward** | `2,500 QCR` | `250,000,000,000 quanta` |
| **Halving Interval** | `2,000,000 blocks` | ~3.8 years at 60s/block |
| **Exact Emission Math** | `2,500 × 2,000,000 × (1 + 1/2 + 1/4 + ...)` | Converges to `10,000,000,000 QCR` (clamped to `MAX_SUPPLY - total_issued`) |
| **Coinbase Maturity** | `100 blocks` (mainnet) / `2 blocks` (devnet) | Prevents reorged reward spending |
| **Difficulty Retarget** | Every `10 blocks` (clamped `0.25×` to `4×`) | Smoothly adapts to normal Windows CPU hashrate changes |
| **Ledger Model** | UTXO | Simpler, easier to audit, minimal attack surface |

---

## 3. Post-Quantum Cryptography Stack

| Component | Algorithm | Standard / Role |
| :--- | :--- | :--- |
| **Transaction Signatures** | **ML-DSA-65** (Dilithium3) | **NIST FIPS 204** — Security Category 3 (~192-bit quantum resistance) |
| **Hashing / PoW Pre-hash / Merkle** | **BLAKE3** (256-bit) | Fast, modern, quantum-resistant symmetric hash (Grover halves to 128-bit) |
| **Address Encoding** | Versioned `qcr1` + Bech32m | `[algo_id: 1B][blake3(pubkey)[0..20]]` — compact & crypto-agile |
| **Wallet Keystore Encryption** | **Argon2id** + **ChaCha20-Poly1305** | Password-hardened AEAD encryption of secret keys on disk |
| **Secret Zeroization** | `zeroize` | Clears sensitive key material from memory on drop |

### Crypto-Agility
Every address carries a **1-byte algorithm identifier**:
* `0x01` = `ML-DSA-65` (default, FIPS 204)
* Future IDs (e.g., `0x02` = `SLH-DSA` / FIPS 205 hash-based backup) can be added cleanly without breaking address parsing or existing UTXOs.

---

## 4. CPU-Friendly Proof-of-Work (Windows PCs)
QuantaCore uses a **memory-hard Argon2id PoW** so regular Windows laptops and desktops can mine fairly without specialized ASICs:
1. Serialize the block header (`version`, `prev_hash`, `merkle_root`, `timestamp`, `bits`, `height`, `nonce`).
2. Pre-hash the header with `BLAKE3` (32 bytes) to form the input buffer.
3. Compute `Argon2id(input, salt = "QuantaCore-QCR-PoW-v1" || network_id, mem_kib, time_cost, lanes)`.
4. Compare the resulting 32-byte digest (big-endian unsigned integer) against `target(bits)`.
5. A block is valid if `pow_hash <= target(bits)`.

**Network profiles:**
* `mainnet`: `65,536 KiB` (64 MiB), `t = 1`, `p = 1` — ASIC-resistant, comfortable on normal Windows PCs.
* `devnet`: `1,024 KiB` (1 MiB), `t = 1`, `p = 1` — fast local testing, CI, and instant mining verification.

---

## 5. Transaction Structure (UTXO)
* `version: u16` (currently `1`)
* `inputs: Vec<TxInput>` — each references `OutPoint { txid, vout }`, plus `algo_id`, `public_key` (1,952 bytes for ML-DSA-65), and `signature` (3,309 bytes for ML-DSA-65).
* `outputs: Vec<TxOutput>` — each holds `amount: u64` (quanta) and `recipient_hash: [u8; 20]` (plus `algo_id: u8`).
* `lock_time: u64`
* **Signing digest:** `BLAKE3` domain-separated hash (`"QCR-TX-SIG-v1"`) over the canonical serialization of the transaction **with signatures and public keys cleared** (prevents malleability of the signing message).
* **TxID:** `BLAKE3` domain-separated hash (`"QCR-TX-ID-v1"`) over the canonical transaction serialization.

### Consensus Rules
1. At most one coinbase transaction per block, at index `0`.
2. Coinbase output sum must not exceed `block_reward(height) + sum(tx_fees)` and total network issuance must never exceed `MAX_SUPPLY`.
3. Every non-coinbase input must reference an existing, unspent, mature UTXO.
4. No double-spends within a block or across the UTXO set.
5. Input `blake3(public_key)[0..20]` and `algo_id` must match the spent UTXO's `recipient_hash` and `algo_id`.
6. Every input's `ML-DSA-65` signature must verify against the canonical signing digest.
7. All amounts use checked arithmetic; `sum(inputs) >= sum(outputs)` (difference is miner fee).

---

## 6. Roadmap
* **Phase 1 (Current):** Core spec, ML-DSA-65 crypto, `qcr1` Bech32m addresses, encrypted wallet, Argon2id PoW.
* **Phase 2 (Current):** Persistent UTXO blockchain, consensus validation, difficulty retargeting, mempool, multi-threaded Windows CPU miner CLI (`quantacore.exe`).
* **Phase 3 (Next):** P2P networking (libp2p / TCP + `X25519 + ML-KEM-768` hybrid encryption), block propagation, fork choice, and peer sync.
* **Phase 4 (Future):** GUI desktop wallet for Windows, fuzzing, external security audit, reproducible builds, public testnet launch.
