#!/usr/bin/env bash
# QuantaCore (QCR) — One-Command Volunteer Mainnet Seed Node Installer (Ubuntu 22.04 / 24.04)
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/vinodsinghmylifeview-png/quantacore/main/scripts/install-seed-node.sh | sudo bash

set -euo pipefail

REPO_URL="https://github.com/vinodsinghmylifeview-png/quantacore.git"
INSTALL_DIR="/opt/quantacore"
DATA_DIR="/opt/quantacore-data"
BIN_PATH="/usr/local/bin/quantacore"
OFFICIAL_SEED="157.20.183.142:9333"
PORT="9333"

echo "=================================================="
echo "  QuantaCore (QCR) Volunteer Seed Node Installer"
echo "=================================================="

# 1. Detect public IPv4 address
PUBLIC_IP="$(curl -4 -fsS --max-time 5 https://ifconfig.me || curl -4 -fsS --max-time 5 https://api.ipify.org || true)"
if [[ -z "${PUBLIC_IP}" ]]; then
  echo "ERROR: Could not auto-detect public IPv4. Set PUBLIC_IP env var and re-run."
  exit 1
fi
echo "[1/6] Public IP detected: ${PUBLIC_IP}"

# 2. Install system packages
echo "[2/6] Installing build dependencies..."
apt-get update -y
apt-get install -y curl git build-essential pkg-config libssl-dev ca-certificates

# 3. Install Rust toolchain if missing
if ! command -v cargo >/dev/null 2>&1; then
  echo "[3/6] Installing Rust toolchain..."
  curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y
fi
export PATH="${HOME}/.cargo/bin:${PATH}"

# 4. Clone or update repository and build release binary
echo "[4/6] Fetching & compiling QuantaCore..."
if [[ -d "${INSTALL_DIR}/.git" ]]; then
  git -C "${INSTALL_DIR}" pull --ff-only
else
  git clone "${REPO_URL}" "${INSTALL_DIR}"
fi
cd "${INSTALL_DIR}"
cargo build --release --locked --bin quantacore

# Stop existing service if updating
if systemctl is-active --quiet quantacore-node 2>/dev/null; then
  systemctl stop quantacore-node
fi
install -m 755 "${INSTALL_DIR}/target/release/quantacore" "${BIN_PATH}"

# Initialize mainnet chain directory if missing
mkdir -p "${DATA_DIR}"
if [[ ! -f "${DATA_DIR}/chain.redb" ]]; then
  "${BIN_PATH}" chain init --data-dir "${DATA_DIR}" --network mainnet
fi

# 5. Open P2P port 9333 if ufw is installed and active
if command -v ufw >/dev/null 2>&1 && ufw status | grep -q "Status: active"; then
  echo "[5/6] Allowing TCP port ${PORT} in UFW firewall..."
  ufw allow "${PORT}/tcp"
else
  echo "[5/6] UFW not active — ensure TCP port ${PORT} is open in your cloud firewall."
fi

# 6. Install & start systemd service
echo "[6/6] Starting quantacore-node systemd service..."
cat <<EOF > /etc/systemd/system/quantacore-node.service
[Unit]
Description=QuantaCore (QCR) Mainnet P2P Seed Node
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory=${INSTALL_DIR}
ExecStart=${BIN_PATH} node --data-dir ${DATA_DIR} --bind 0.0.0.0:${PORT} --advertise ${PUBLIC_IP}:${PORT} --peer ${OFFICIAL_SEED}
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable --now quantacore-node

echo ""
echo "=================================================="
echo "  QuantaCore Seed Node is LIVE!"
echo "  Address : ${PUBLIC_IP}:${PORT}"
echo "  Logs    : journalctl -u quantacore-node -f"
echo "  Status  : quantacore peer status --addr ${PUBLIC_IP}:${PORT} --network mainnet"
echo "=================================================="
echo "Share your node IP on BitcoinTalk to be listed:"
echo "  https://bitcointalk.org/index.php?topic=5604744"
