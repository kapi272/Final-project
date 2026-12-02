#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT_DIR"

PID_FILE="data/.host_agent.pid"
TOKEN_FILE="data/.host_agent.env"

if [ -f "$PID_FILE" ]; then
    OLD_PID="$(cat "$PID_FILE" 2>/dev/null || true)"
    if [ -n "$OLD_PID" ] && kill -0 "$OLD_PID" 2>/dev/null; then
        echo "Stopping Host Wi-Fi Discovery Agent (PID $OLD_PID)..."
        kill "$OLD_PID" 2>/dev/null || true
    fi
    rm -f "$PID_FILE"
fi
rm -f "$TOKEN_FILE"

echo "Stopping Docker Compose stack..."
docker compose down
