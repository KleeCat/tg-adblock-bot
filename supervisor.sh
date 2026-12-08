#!/bin/sh
# Lightweight self-healing supervisor for proot/container environments without systemd.
set -eu

APP_DIR="/opt/tg-business-adblock"
DATA_DIR="$APP_DIR/runtime-data"
PID_FILE="$DATA_DIR/supervisor.pid"
BOT_PID_FILE="$DATA_DIR/bot.pid"
LOG_FILE="$DATA_DIR/bot.log"
MAX_LOG_BYTES=5242880

mkdir -p "$DATA_DIR"
chmod 700 "$DATA_DIR"

is_supervisor_alive() {
    if [ ! -f "$PID_FILE" ]; then
        return 1
    fi
    spid=$(cat "$PID_FILE" 2>/dev/null || true)
    case "$spid" in ''|*[!0-9]*) return 1;; esac
    if [ ! -r "/proc/$spid/cmdline" ]; then
        return 1
    fi
    tr '\0' ' ' < "/proc/$spid/cmdline" | grep -q "supervisor.sh"
}

rotate_log_if_needed() {
    if [ -f "$LOG_FILE" ]; then
        sz=$(wc -c < "$LOG_FILE" 2>/dev/null || echo 0)
        if [ "$sz" -ge "$MAX_LOG_BYTES" ]; then
            mv -f "$LOG_FILE" "$LOG_FILE.1"
        fi
    fi
}

cmd="${1:-ensure}"

case "$cmd" in
    _loop)
        echo "$$" > "$PID_FILE"
        cd "$APP_DIR"
        while true; do
            rotate_log_if_needed
            python3 -u "$APP_DIR/main.py" >> "$LOG_FILE" 2>&1 &
            bpid=$!
            echo "$bpid" > "$BOT_PID_FILE"
            wait "$bpid" || true
            sleep 3
        done
        ;;
    start|ensure)
        if is_supervisor_alive; then
            echo "tg-business-adblock supervisor already running (pid=$(cat "$PID_FILE"))"
            exit 0
        fi
        nohup /bin/sh "$APP_DIR/supervisor.sh" _loop >/dev/null 2>&1 </dev/null &
        sleep 1
        if is_supervisor_alive; then
            echo "tg-business-adblock supervisor started (pid=$(cat "$PID_FILE"))"
        else
            echo "Failed to start supervisor" >&2
            exit 1
        fi
        ;;
    stop)
        if [ -f "$PID_FILE" ]; then
            spid=$(cat "$PID_FILE" 2>/dev/null || true)
            [ -n "$spid" ] && kill "$spid" 2>/dev/null || true
            rm -f "$PID_FILE"
        fi
        if [ -f "$BOT_PID_FILE" ]; then
            bpid=$(cat "$BOT_PID_FILE" 2>/dev/null || true)
            if [ -n "$bpid" ]; then
                kill "$bpid" 2>/dev/null || true
                for _i in 1 2 3 4 5; do
                    [ ! -r "/proc/$bpid/cmdline" ] && break
                    sleep 1
                done
                kill -9 "$bpid" 2>/dev/null || true
            fi
            rm -f "$BOT_PID_FILE"
        fi
        echo "Stopped."
        ;;
    restart)
        /bin/sh "$APP_DIR/supervisor.sh" stop
        sleep 1
        /bin/sh "$APP_DIR/supervisor.sh" start
        ;;
    status)
        if is_supervisor_alive; then
            bpid=$(cat "$BOT_PID_FILE" 2>/dev/null || echo "?")
            echo "RUNNING supervisor_pid=$(cat "$PID_FILE") bot_pid=$bpid"
            tail -n 15 "$LOG_FILE" 2>/dev/null || true
        else
            echo "STOPPED"
            exit 1
        fi
        ;;
    *)
        echo "Usage: $0 {start|ensure|stop|restart|status}" >&2
        exit 2
        ;;
esac
