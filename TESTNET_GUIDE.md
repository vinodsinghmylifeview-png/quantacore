# QuantaCore (`QCR`) — Public Testnet Launch Guide (Windows)

This guide explains how to run a multi-PC **QuantaCore (`QCR`)** testnet across your LAN or the Internet using hybrid **`X25519 + ML-KEM-768`** encrypted P2P networking.

## 1. Windows Firewall Rule (Seed / Node Host)
Open **PowerShell as Administrator** on the host PC to allow inbound P2P connections on port `9333`:

```powershell
New-NetFirewallRule -DisplayName "QuantaCore P2P (TCP 9333)" -Direction Inbound -Protocol TCP -LocalPort 9333 -Action Allow
```

If hosting over the Internet, forward TCP port `9333` on your router to your PC's local IP.

## 2. Start the First Seed Node (PC 1)
```powershell
cd d:\Antigravity\CryptoCurrency
.\target\release\quantacore.exe chain init --data-dir .\testnet-data --network devnet
.\target\release\quantacore.exe node --data-dir .\testnet-data --bind 0.0.0.0:9333
```

## 3. Connect & Sync Additional Nodes (PC 2, PC 3, ...)
Replace `<SEED_IP>` with PC 1's LAN or public IP:

```powershell
.\target\release\quantacore.exe chain init --data-dir .\testnet-data --network devnet
.\target\release\quantacore.exe node --data-dir .\testnet-data --bind 0.0.0.0:9333 --peer <SEED_IP>:9333
```

Nodes automatically:
* Encrypt all traffic with **`X25519 + ML-KEM-768` (FIPS 203)** + `ChaCha20-Poly1305`
* Discover each other via `Announce` / `GetPeers`
* Resolve forks using **most cumulative work** (`try_reorg`)
* Gossip valid blocks and transactions without loops (`SeenCache`)
* **Rate-limit** (`20` conns / `10s` per IP) and **temporarily ban** (`10 min`) misbehaving IPs

## 4. Mine & Transact Against the Testnet
```powershell
.\target\release\quantacore.exe wallet new --out mywallet.json
.\target\release\quantacore.exe mine --wallet mywallet.json --data-dir .\testnet-data --blocks 0 --threads 4 --peer <SEED_IP>:9333
```

## 5. Before Any Real Mainnet Launch
* Verify all binaries against [SHA256SUMS.txt](SHA256SUMS.txt).
* Populate `DEFAULT_MAINNET_SEEDS` in `src/params.rs` with independent community operators.
* Complete an external cryptographic & security audit (see [SECURITY_AUDIT.md](SECURITY_AUDIT.md)).
