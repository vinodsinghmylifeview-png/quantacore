# QuantaCore (`QCR`) — Security Architecture & External Audit Guide (`v0.12.2`)

> **Audit Status:** **Self-reviewed & automated tests passing (`29/29` core + `3/3` Android JNI).**
> An **independent third-party security audit** has **NOT yet been conducted**. Do not risk significant real economic value until external cryptographers and security engineers review the codebase.

---

## 1. Threat Model & Implemented Defenses

| Threat | Mitigation Implemented | Location |
| :--- | :--- | :--- |
| **Quantum signature forgery (Shor's)** | NIST **FIPS 204 `ML-DSA-65`** + **FIPS 205 `SLH-DSA-SHAKE-128f`** backup | `src/crypto.rs`, `tests/security_tests.rs` |
| **Harvest-now, decrypt-later P2P** | Hybrid **`X25519 + ML-KEM-768` (FIPS 203)** + `ChaCha20-Poly1305` | `src/p2p_crypto.rs` |
| **P2P replay / reordering** | Strict directional 64-bit monotonic counter nonces | `src/p2p_crypto.rs` |
| **Memory-corruption bugs** | Pure Rust (`unsafe`-free application code except minimal Android JNI boundary) | Workspace-wide |
| **Wallet theft / tampering** | `Argon2id` + `ChaCha20-Poly1305` AEAD + `zeroize` on drop | `src/wallet.rs`, `wasm-wallet/`, `android-miner/rust-core/` |
| **Double-spending & malleability** | Canonical `QCR-TX-SIG-v1` digest, UTXO tracking, mempool/block dedup | `src/tx.rs`, `src/chain.rs`, `tests/security_tests.rs` |
| **Supply inflation > 10B QCR** | Checked `u64` math + hard `MAX_SUPPLY` clamp | `src/params.rs`, `src/chain.rs` |
| **Difficulty floor overflow / timestamp gaming** | `mul_div_u256_v2()` at height `350`, `MTP-11`, `MAX_FUTURE_DRIFT_SECS = 120` | `src/pow.rs`, `src/chain.rs` |
| **Deep fork / 51% rewrite** | `MAX_REORG_DEPTH = 100`, cumulative-work fork choice, full genesis validation | `src/chain.rs`, `tests/security_tests.rs` |
| **DoS / spam / peer abuse** | `MAX_FRAME_BYTES = 8 MiB`, `MAX_TX_BYTES = 2 MiB`, `MAX_BLOCK_BYTES = 2.5 MiB`, `MAX_MEMPOOL_TXS = 1,000`, `MIN_RELAY_FEE = 1,000`, per-IP rate limit & ban scoring | `src/p2p.rs`, `src/params.rs` |
| **Cross-platform key mismatch** | Unified `u32` LE length-prefixed `domain_hash()` across core, WASM & Android JNI | `src/crypto.rs`, `wasm-wallet/`, `android-miner/rust-core/` |
| **Pool payout spoofing** | Token-protected `POST /api/pool/mark-paid` (disabled without `--admin-token`) + public `TxID` history | `src/pool.rs` |

---

## 2. Priority Scope for Independent Third-Party Auditors
1. **Consensus & Monetary Integrity:** `src/params.rs`, `src/pow.rs`, `src/tx.rs`, `src/block.rs`, `src/chain.rs`.
2. **Cryptography & Key Derivation:** `src/crypto.rs`, `src/wallet.rs`, `src/p2p_crypto.rs`, `wasm-wallet/src/lib.rs`, `android-miner/rust-core/src/lib.rs`.
3. **Network & HTTP Attack Surfaces:** `src/p2p.rs`, `src/explorer.rs` (`/api/tx/submit`, request body parsing, CORS, XSS escaping), `src/pool.rs` (`submit_share`, `mark_paid`, auth token handling).
4. **Storage Atomicity:** `src/storage.rs` (`redb` incremental writes, crash recovery, reorg consistency).
5. **Android Service & JNI Safety:** `android-miner/app/src/main/java/live/quantacore/miner/` (`MiningService.kt`, `MainActivity.kt`, `NativeMiner.kt`).

---

## 3. Known Limitations & Operational Risks (As of `v0.12.2`)
1. **Single default seed node:** Only `157.20.183.142:9333` is currently hard-coded until volunteer seed nodes establish uptime.
2. **No automated pool payouts:** Pool tracks `owed_quanta` / `paid_quanta` safely without storing hot private keys on the VPS; operator disburses payouts from an offline/desktop wallet.
3. **HTTP Explorer/Pool XSS & rate-limiting hardening:** Public JSON/HTML endpoints rely on Caddy reverse-proxy TLS and would benefit from explicit CSP headers and per-IP rate limiting before high traffic.
4. **No deterministic/signed releases yet:** Debug-signed Android APK and unsigned Windows binaries; reproducible builds & code signing are planned.
5. **Large post-quantum tx storage:** `ML-DSA-65` inputs are ~`5.3 KB` each; block pruning will be needed under sustained high transaction volume.

---

## 4. Verification & Reproducible Test Commands

```powershell
# Core unit & adversarial security tests (locked dependencies)
cargo test --locked

# Android JNI Rust wallet + PoW tests
cargo test --manifest-path android-miner\rust-core\Cargo.toml

# Optimized release builds
cargo build --release --locked
```

```bash
# Optional static/dependency audit (if cargo-audit is installed)
cargo audit
```

## 5. Responsible Disclosure
Report security vulnerabilities privately via Telegram (`@quantacore_qcr`) or GitHub Security Advisories on `vinodsinghmylifeview-png/quantacore` before public disclosure.
