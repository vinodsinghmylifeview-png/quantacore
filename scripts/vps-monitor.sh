#!/usr/bin/env bash
# QuantaCore (QCR) — Lightweight VPS Health Monitor with Telegram Alerts
#
# Setup on VPS (Ubuntu 22.04 / 24.04):
#   1. Create a bot with @BotFather and get your numeric chat_id (e.g. via @userinfobot).
#   2. Create /etc/quantacore-monitor.env (chmod 600):
#        BOT_TOKEN="123456:ABC-your-token"
#        CHAT_ID="your-numeric-chat-id"
#   3. Add cron job (runs every 5 minutes):
#        (crontab -l 2>/dev/null; echo "*/5 * * * * /opt/quantacore/scripts/vps-monitor.sh") | crontab -

set -euo pipefail

ENV_FILE="/etc/quantacore-monitor.env"
STATE_FILE="/tmp/quantacore-monitor-state"
DISK_THRESHOLD=80
MEM_THRESHOLD=90
LAG_THRESHOLD=15

if [[ ! -f "${ENV_FILE}" ]]; then
  echo "Missing ${ENV_FILE}. Create it with BOT_TOKEN and CHAT_ID." >&2
  exit 1
fi

# shellcheck disable=SC1090
source "${ENV_FILE}"

send_telegram() {
  local msg="$1"
  curl -fsS -m 10 -X POST "https://api.telegram.org/bot${BOT_TOKEN}/sendMessage" \
    -d "chat_id=${CHAT_ID}" \
    -d "disable_web_page_preview=true" \
    --data-urlencode "text=${msg}" >/dev/null || true
}

ISSUES=()

# 1. Check systemd services
for svc in quantacore-node quantacore-explorer quantacore-pool caddy; do
  if ! systemctl is-active --quiet "${svc}" 2>/dev/null; then
    ISSUES+=("Service DOWN: ${svc}")
  fi
done

# 2. Check Explorer & Pool HTTPS endpoints + height lag
EXP_JSON="$(curl -fsS -m 8 "https://quantacore.live/api/status" 2>/dev/null || true)"
POOL_JSON="$(curl -fsS -m 8 "https://pool.quantacore.live/api/pool/status" 2>/dev/null || true)"

EXP_H=""
POOL_H=""

if [[ -z "${EXP_JSON}" ]]; then
  ISSUES+=("Explorer unreachable: https://quantacore.live/api/status")
else
  EXP_H="$(echo "${EXP_JSON}" | grep -o '"height":[0-9]*' | head -n1 | cut -d: -f2 || true)"
fi

if [[ -z "${POOL_JSON}" ]]; then
  ISSUES+=("Pool unreachable: https://pool.quantacore.live/api/pool/status")
else
  POOL_H="$(echo "${POOL_JSON}" | grep -o '"height":[0-9]*' | head -n1 | cut -d: -f2 || true)"
fi

if [[ -n "${EXP_H}" && -n "${POOL_H}" ]]; then
  DIFF=$((POOL_H - EXP_H))
  if (( DIFF > LAG_THRESHOLD )); then
    ISSUES+=("Explorer lag: explorer #${EXP_H} vs pool #${POOL_H} (${DIFF} blocks behind)")
  fi
fi

# 3. Check root disk usage
DISK_PCT="$(df -P / | awk 'NR==2 {gsub(/%/,"",$5); print $5}')"
if (( DISK_PCT >= DISK_THRESHOLD )); then
  ISSUES+=("Disk usage HIGH: ${DISK_PCT}% used (threshold ${DISK_THRESHOLD}%)")
fi

# 4. Check RAM usage
MEM_PCT="$(free | awk '/Mem:/ {printf "%.0f", ($3/$2)*100}')"
if (( MEM_PCT >= MEM_THRESHOLD )); then
  ISSUES+=("RAM usage HIGH: ${MEM_PCT}% used (threshold ${MEM_THRESHOLD}%)")
fi

# 5. Send alert only on state change (no spam!)
PREV_STATE="OK"
if [[ -f "${STATE_FILE}" ]]; then
  PREV_STATE="$(cat "${STATE_FILE}")"
fi

if (( ${#ISSUES[@]} > 0 )); then
  CURR_STATE="$(printf '%s\n' "${ISSUES[@]}")"
  if [[ "${CURR_STATE}" != "${PREV_STATE}" ]]; then
    BODY="🚨 QuantaCore VPS Alert ($(hostname))\n\n$(printf '• %s\n' "${ISSUES[@]}")"
    send_telegram "$(printf '%b' "${BODY}")"
    printf '%s' "${CURR_STATE}" > "${STATE_FILE}"
  fi
else
  if [[ "${PREV_STATE}" != "OK" ]]; then
    BODY="✅ QuantaCore VPS RECOVERED ($(hostname))\nAll services healthy • Explorer #${EXP_H:-?} • Pool #${POOL_H:-?} • Disk ${DISK_PCT}% • RAM ${MEM_PCT}%"
    send_telegram "$(printf '%b' "${BODY}")"
    echo "OK" > "${STATE_FILE}"
  fi
fi
