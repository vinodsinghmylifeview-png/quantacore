# QuantaCore (`QCR`) — Security Architecture & Audit Checklist (v0.1)

## 1. Threat Model & Implemented Defenses

| Threat | Mitigation Implemented | Verified In |
| :--- | :--- | :--- |
| **Quantum key forgery (Shor's algorithm)** | NIST **FIPS 204 `ML-DSA-65`** (Dilithium3, Security Category 3) for all transaction signatures | `src/crypto.rs`, `tests/security_tests.rs` |
| **Harvest-now, decrypt-later P2P eavesdropping** | Hybrid **`X25519 + ML-KEM-768` (FIPS 203)** key exchange + directional `ChaCha20-Poly1305` AEAD | `src/p2p_crypto.rs` |
| **P2P replay / reordering** | Strict monotonically increasing 64-bit counter nonces per direction | `src/p2p_crypto.rs` |
| **Memory-corruption vulnerabilities** | Pure Rust memory-safe codebase (`unsafe`-free application code) | Workspace-wide |
| **Wallet theft / brute-force / tampering** | `Argon2id` (64 MiB, `t=3`) KDF + `ChaCha20-Poly1305` AEAD + `zeroize` on drop | `src/wallet.rs`, `tests/security_tests.rs` |
| **Double-spending & tx malleability** | Canonical signing digest (inputs/outputs stripped of sigs), UTXO set check, mempool & block dedup | `src/tx.rs`, `src/chain.rs`, `tests/security_tests.rs` |
| **Inflation beyond 10B QCR cap** | Checked `u64` arithmetic + hard `MAX_SUPPLY` clamping in `block_reward()` and `apply_block_internal()` | `src/params.rs`, `src/chain.rs`, `tests/security_tests.rs` |
| **ASIC/GPU centralization** | Memory-hard **Argon2id** CPU PoW (`64 MiB` on `mainnet`, `1 MiB` on `devnet`) | `src/pow.rs` |
| **DoS via oversized frames/txs/blocks** | `MAX_FRAME_BYTES` (8 MiB), `MAX_TX_BYTES` (256 KiB), `MAX_BLOCK_TXS` (500), `MAX_PEERS` (64), bounded `SeenCache` | `src/p2p_crypto.rs`, `src/p2p.rs`, `src/params.rs` |
| **Longer-chain / fork attacks** | Most-cumulative-work `try_reorg()` validates candidate chain completely from genesis before replacing state | `src/chain.rs`, `tests/security_tests.rs` |

---

## 2. Known v0.1 Prototype Limitations (Must Address Before Real Mainnet Value)

1. **Persistence format:** Currently uses atomic JSON (`chain.json`) for clarity and inspectability. Before high-throughput mainnet use, migrate to compact binary encoding + embedded KV DB (e.g., `rocksdb` or `redb`) with pruning.
2. **Networking hardening:** Add per-IP connection rate limiting, peer scoring/banning for invalid blocks, DNS seed bootstrap, and TLS-free authenticated peer identities to resist Sybil and eclipse attacks.
3. **Independent third-party audit:** No new cryptocurrency should carry real economic value until external cryptographers and security auditors review consensus, P2P framing, and wallet code.
4. **Public testnet soak period:** Run an open multi-operator testnet for several months (testing difficulty retargeting, reorgs, and adversarial traffic) before launching mainnet.
5. **Reproducible builds & code signing:** Publish deterministic build instructions, pin `Cargo.lock`, and sign Windows release binaries (`quantacore.exe`, `quantacore-gui.exe`).

---

## 3. Pre-Release Audit Commands (Windows PowerShell)

```powershell
# Verify all unit & adversarial integration tests with locked dependencies
cargo test --locked

# Build optimized release binaries with locked dependencies
cargo build --release --locked

# Generate SHA-256 integrity manifest
Get-FileHash .\target\release\quantacore.exe, .\target\release\quantacore-gui.exe -Algorithm SHA256 |
    Format-Table Hash, Path -AutoSize | Out-File .\SHA256SUMS.txt -Encoding utf8
```
