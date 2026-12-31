# QuantaCore (`QCR`) — Whitepaper

**A Post-Quantum, CPU-Minable, Fair-Launch UTXO Cryptocurrency**
*Version 1.0 — December 2026*

---

## Abstract
Advances in quantum computing threaten the elliptic-curve signatures (`ECDSA`, `Ed25519`) and classical key exchanges (`ECDH`) that underpin most existing blockchains. **QuantaCore (`QCR`)** is an open-source, pure-Rust UTXO cryptocurrency designed from genesis with NIST-standardized post-quantum cryptography (`ML-DSA-65`, `SLH-DSA`, `ML-KEM-768`), quantum-resistant hashing (`BLAKE3`), memory-hard CPU-friendly Proof-of-Work (`Argon2id`), and a strict zero-premine fair launch.

---

## 1. Motivation
Classical blockchains expose public keys directly on-chain or at spend time. A sufficiently powerful quantum computer running Shor's algorithm could derive private keys from exposed elliptic-curve public keys and steal funds or forge transactions. Similarly, classical unencrypted or ECDH-only P2P traffic is vulnerable to *harvest-now, decrypt-later* attacks.

QuantaCore addresses these threats cleanly from Block `#0` without relying on experimental, unstandardized cryptography:
1. **Transaction Signatures:** Primary lattice-based **FIPS 204 `ML-DSA-65`** with hash-based backup **FIPS 205 `SLH-DSA-SHAKE-128f`**.
2. **P2P Transport:** Hybrid **`X25519 + ML-KEM-768` (FIPS 203)** key exchange paired with **`ChaCha20-Poly1305`** AEAD and directional monotonic nonces.
3. **Hashing & Addresses:** Domain-separated **`BLAKE3`** and versioned crypto-agile Bech32m (`qcr1...`) addresses.
4. **Fair CPU Mining:** Memory-hard **`Argon2id`** Proof-of-Work (`64 MiB` per hash on mainnet) to resist ASIC centralization and allow participation on ordinary laptops, desktops, and small VPS servers.

---

## 2. Monetary Policy & Tokenomics
QuantaCore enforces a fixed, predictable, zero-inflation long-term supply cap directly in consensus:

| Property | Value |
| :--- | :--- |
| **Ticker** | `QCR` |
| **Precision** | 8 decimals (`1 QCR = 100,000,000 quanta`) |
| **Max Supply** | `10,000,000,000 QCR` (`10^18 quanta`, fits safely in `u64`) |
| **Spendable Premine** | **`0 QCR`** (genesis reward sent to deterministic unspendable burn address) |
| **Target Block Time** | `60 seconds` |
| **Initial Block Reward** | `2,500 QCR` |
| **Halving Interval** | Every `2,000,000` blocks (~3.8 years) |
| **Coinbase Maturity** | `100` blocks on mainnet |
| **Long-Term Security** | Transaction fees (`reward_plus_fees`) sustain miners once block subsidy reaches zero |

Total emission converges strictly below `10,000,000,000 QCR` using checked integer arithmetic (`u64`).

---

## 3. Consensus & Security Architecture
* **UTXO Ledger:** Minimal, deterministic, easy-to-audit state machine stored in crash-safe embedded ACID binary storage (`redb` + `bincode`).
* **Difficulty Adjustment (`v2` at height `#350`):** Retargets every `10` blocks with a `0.25×` to `4×` clamp and a 48-byte overflow-free intermediate product buffer (`mul_div_u256_v2`).
* **Timestamp Protection:** Enforces `timestamp >= prev_timestamp`, `timestamp >= MTP-11` (Median Time Past of last 11 blocks), and `timestamp <= now + 120s`.
* **Fork Choice & Reorg Cap:** Most-cumulative-work chain wins, validated completely from genesis with `MAX_REORG_DEPTH = 100`.
* **Locked Genesis Hash:** Mainnet genesis hash (`a69abe1ebd0b132cfcb0d8c50624297eff86be38c6280015605f23f386aa3b14`) is enforced both in tests and at runtime.
* **P2P Mempool Sync (`v0.10.3`):** Encrypted `GetMempool` / `Mempool` messages allow miners and pools to automatically include pending network transactions.

---

## 4. Ecosystem & Accessibility
QuantaCore ships as a complete, self-contained ecosystem:
* **Desktop Wallet & CPU Miner (`quantacore-gui.exe`):** Dark-themed native Windows app with non-blocking background chain sync, progress bar, auto-retry mining, and built-in Explorer.
* **Mobile PWA Wallet (`https://quantacore.live/wallet`):** Installable on Android & iOS, powered by a `341 KB` non-custodial Rust WASM engine (`ML-DSA-65`, `SLH-DSA`, 24-word BIP-39, QR send/receive).
* **Native Android Wallet & Pool Miner APK:** Kotlin + native ARM64 Rust JNI app with foreground service, charging-only mode, and `38°C` thermal guard.
* **Public Block Explorer (`https://quantacore.live`):** Live blocks, full hashes/addresses, SVG Block Time & Hashrate charts, Top Miners, Rich List, and online public node checker (`/api/peers`).
* **Mining Pool (`https://pool.quantacore.live`):** Proportional share accounting (`pool_state.json`), 1% fee, built-in Web/WASM miner, token-protected payout deduction, and public `TxID` payout proofs.
* **1-Command Volunteer Seed Node:** Automated Ubuntu installer (`scripts/install-seed-node.sh`) + Docker Compose setup (`docker-compose.yml`).

---

## 5. Honest Limitations & Roadmap
QuantaCore is an **early, open-source community mainnet beta**. Key priorities before pursuing significant economic value or exchange listings:
1. **Decentralization:** Grow from 1 official seed node to `3–5+` independent community-operated seed nodes worldwide.
2. **Independent Third-Party Security Audit:** External cryptographic and systems audit covering consensus, P2P framing, wallet keystores, WASM signing, and pool accounting.
3. **Storage Scaling:** Evaluate block pruning and optimized sync as real transaction volume grows (given `ML-DSA-65` transaction sizes of ~`5.3 KB`/input).
4. **Native Token Layer / Interoperability (Future):** Optional `QCR-20` UTXO-tagged tokens and/or audited wrapped bridge (`wQCR`) once audit and community milestones are complete.

---

## 6. Official Links
* **GitHub:** https://github.com/vinodsinghmylifeview-png/quantacore
* **Releases:** https://github.com/vinodsinghmylifeview-png/quantacore/releases/latest
* **Explorer:** https://quantacore.live
* **Mobile Wallet:** https://quantacore.live/wallet
* **Mining Pool:** https://pool.quantacore.live
* **BitcoinTalk `[ANN]`:** https://bitcointalk.org/index.php?topic=5604744
* **Telegram:** https://t.me/quantacore_qcr
