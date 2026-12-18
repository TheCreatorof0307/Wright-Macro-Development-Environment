#!/bin/bash
# MANTA Gateway daemon script
GW_BIN="${MANTA_GW_BIN:-$(cd "$(dirname "$0")" && pwd)/manta-gateway}"
PID_FILE="/tmp/manta-gateway.pid"
LOG_FILE="/tmp/manta-gateway.log"
GW_ADDR="${MANTA_GATEWAY_ADDR:-127.0.0.1:8794}"
GW_URL="http://${GW_ADDR}"

case "$1" in
    start)
        if [ -f "$PID_FILE" ] && kill -0 "$(cat "$PID_FILE")" 2>/dev/null; then
            echo "Gateway already running (PID $(cat "$PID_FILE"))"
        else
            nohup "$GW_BIN" > "$LOG_FILE" 2>&1 &
            echo $! > "$PID_FILE"
            sleep 1
            if curl -s "${GW_URL}/health" > /dev/null; then
                echo "Gateway started (PID $(cat $PID_FILE))"
            else
                echo "Gateway failed to start"
                cat "$LOG_FILE"
            fi
        fi
        ;;
    stop)
        if [ -f "$PID_FILE" ]; then
            kill "$(cat "$PID_FILE")" 2>/dev/null
            rm -f "$PID_FILE"
            echo "Gateway stopped"
        fi
        ;;
    status)
        if [ -f "$PID_FILE" ] && kill -0 "$(cat "$PID_FILE")" 2>/dev/null; then
            echo "Gateway running (PID $(cat "$PID_FILE"))"
            curl -s "${GW_URL}/health"
        else
            echo "Gateway not running"
        fi
        ;;
    *)
        echo "Usage: $0 {start|stop|status}"
        ;;
esac
