#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT_DIR"

mkdir -p data honeypot/logs

PID_FILE="data/.host_agent.pid"
TOKEN_FILE="data/.host_agent.env"
LOG_FILE="data/host_agent.log"

# Stop any prior host discovery agent instance
if [ -f "$PID_FILE" ]; then
    OLD_PID="$(cat "$PID_FILE" 2>/dev/null || true)"
    if [ -n "$OLD_PID" ] && kill -0 "$OLD_PID" 2>/dev/null; then
        kill "$OLD_PID" 2>/dev/null || true
        sleep 0.4
    fi
    rm -f "$PID_FILE"
fi

# Generate a fresh per-boot shared secret token for container -> host agent auth
HOST_AGENT_TOKEN="$(python3 -c 'import secrets; print(secrets.token_urlsafe(24))')"
export HOST_AGENT_TOKEN
export HOST_DISCOVERY_AGENT_URL="http://host.docker.internal:8051"

cat > "$TOKEN_FILE" <<EOF
HOST_AGENT_TOKEN=$HOST_AGENT_TOKEN
HOST_DISCOVERY_AGENT_URL=$HOST_DISCOVERY_AGENT_URL
EOF
chmod 600 "$TOKEN_FILE"

echo "[1/3] Starting Host Wi-Fi LAN Discovery Agent on port 8051..."
nohup python3 "$ROOT_DIR/scripts/host_discovery_agent.py" > "$LOG_FILE" 2>&1 < /dev/null &
AGENT_PID=$!
echo "$AGENT_PID" > "$PID_FILE"
sleep 1

if kill -0 "$AGENT_PID" 2>/dev/null; then
    echo "      Host Agent running (PID $AGENT_PID)"
else
    echo "      Warning: Host Agent failed to start (check $LOG_FILE). Continuing with Docker bridge mode."
fi

echo "[2/3] Ensuring Docker Engine is running & starting 7-container SOC stack..."
docker compose up -d

echo "[3/3] Checking detected host LAN network..."
python3 - <<'PYEOF'
from scripts.host_discovery_agent import detect_host_network_context
ctx = detect_host_network_context()
print(f"      Active Interface : {ctx.get('interface')}")
print(f"      Host LAN IP      : {ctx.get('host_ip') or 'N/A'}")
print(f"      Auto Subnet      : {ctx.get('default_subnet')}")
PYEOF
echo ""
echo "SOC Dashboard Ready: http://localhost:8050"
