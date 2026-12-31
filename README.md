<p align="center">
  <img src="assets/quantacore-logo.svg" alt="QuantaCore (QCR) Logo" width="140" />
</p>

# QuantaCore (`QCR`)

**QuantaCore (`QCR`)** is a quantum-safe, CPU-minable UTXO cryptocurrency written in **Rust**, designed to run and mine natively on normal Windows PCs.

## Key Features
- **Quantum-Safe Signatures:** NIST **FIPS 204 `ML-DSA-65`** (Dilithium3, Security Category 3)
- **Fast Quantum-Resistant Hashing:** **BLAKE3** (256-bit, domain-separated)
- **Crypto-Agile Addresses:** Versioned Bech32m `qcr1...` addresses (1-byte algorithm tag)
- **CPU-Friendly Mining (Windows):** Memory-hard **Argon2id** Proof-of-Work with configurable thread count
- **Encrypted Wallets:** **Argon2id** KDF + **ChaCha20-Poly1305** AEAD + `zeroize` memory wiping
- **Hard Supply Cap:** Fixed **10,000,000,000 QCR** (8 decimals, 60s target block time, 2,500 QCR initial reward, halving every 2,000,000 blocks)

## Official Links, Genesis Hashes & Seed Node
* **Live Block Explorer (HTTPS):** **https://quantacore.live**
* **Mobile PWA Wallet (Android/iOS):** **https://quantacore.live/wallet**
* **Mining Pool + Web Miner:** **https://pool.quantacore.live**
* **Downloads (Win64 & Android APK):** **https://github.com/vinodsinghmylifeview-png/quantacore/releases/latest**
* **BitcoinTalk `[ANN]` Thread:** **https://bitcointalk.org/index.php?topic=5604744**
* **Telegram Community:** **https://t.me/quantacore_qcr**
* **Official X (Twitter):** **https://x.com/QuantaCore_QCR**

## Run a Volunteer Seed Node (1 Command)

Help decentralize QuantaCore (`QCR`) on any small Ubuntu 22.04 / 24.04 VPS (`1 vCPU / 1 GB RAM`, TCP port `9333` open):

```bash
curl -fsSL https://raw.githubusercontent.com/vinodsinghmylifeview-png/quantacore/main/scripts/install-seed-node.sh | sudo bash
```

Or with **Docker**:

```bash
git clone https://github.com/vinodsinghmylifeview-png/quantacore.git && cd quantacore
docker compose up -d --build
```

| Network | Genesis Block Hash (`Block #0`) | Official Seed Node |
| :--- | :--- | :--- |
| **`mainnet`** | `a69abe1ebd0b132cfcb0d8c50624297eff86be38c6280015605f23f386aa3b14` | `157.20.183.142:9333` |
| **`devnet`** | `775830bdde75e691c14878da2768e19c40623d0312a23be90b8dc9a9b0585970` | *(local)* |

See [WHITEPAPER.md](WHITEPAPER.md), [SPEC.md](SPEC.md), and [SECURITY_AUDIT.md](SECURITY_AUDIT.md) for full protocol, tokenomics, and audit details.

## Quick Start (Windows PowerShell)

```powershell
# Build release binary
cargo build --release

# Print full specification
.\target\release\quantacore.exe spec

# Create encrypted quantum-safe wallets
.\target\release\quantacore.exe wallet new --out alice.json
.\target\release\quantacore.exe wallet new --out bob.json

# Initialize local devnet chain
.\target\release\quantacore.exe chain init --data-dir .\data --network devnet

# Mine blocks on your CPU (uses half of logical cores by default, or pass --threads 4)
.\target\release\quantacore.exe mine --wallet alice.json --data-dir .\data --blocks 4 --threads 4

# Check balance
.\target\release\quantacore.exe wallet balance --wallet alice.json --data-dir .\data

# Send QCR (signed with ML-DSA-65)
$bob = .\target\release\quantacore.exe wallet address --wallet bob.json
.\target\release\quantacore.exe tx send --wallet alice.json --to $bob --amount 50 --fee 0.01 --data-dir .\data

# Mine 1 block to confirm the transaction, then verify the whole chain
.\target\release\quantacore.exe mine --wallet alice.json --data-dir .\data --blocks 1
.\target\release\quantacore.exe chain verify --data-dir .\data
```

## P2P Networking (`X25519 + ML-KEM-768` Hybrid Encryption)

```powershell
# Terminal 1: Start Node A
.\target\release\quantacore.exe node --data-dir .\dataA --bind 127.0.0.1:9333

# Terminal 2: Query Node A over encrypted hybrid PQ channel
.\target\release\quantacore.exe peer status --addr 127.0.0.1:9333 --network devnet

# Sync Node B from Node A
.\target\release\quantacore.exe chain init --data-dir .\dataB --network devnet
.\target\release\quantacore.exe peer sync --addr 127.0.0.1:9333 --data-dir .\dataB

# Mine and automatically broadcast new blocks to Node A
.\target\release\quantacore.exe mine --wallet alice.json --data-dir .\dataB --blocks 1 --peer 127.0.0.1:9333
```

## Windows Desktop GUI (`quantacore-gui.exe`)

```powershell
# Launch the native Windows wallet & one-click CPU miner GUI
.\target\release\quantacore-gui.exe
```
