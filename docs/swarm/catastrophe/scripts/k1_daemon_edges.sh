#!/usr/bin/env bash
# Pod K1 daemon lifecycle/fault-injection probe (temp-only, no repo/source writes).
set -u
B=/mnt/kira1/build/wright-sde/cargo/release/wright-kerneld
RPC=/home/kira0/wright-sde/docs/swarm/catastrophe/scripts/k1_rpc.py
BASE_DB=${BASE_DB:-/tmp/opencode/catsweep-k1-01-base/data/caps.db}
TS=$(date +%s%3N)

new_root() {
  local name=$1
  local r="/tmp/opencode/catsweep-k1-edge-${name}-${TS}"
  mkdir -p "$r"/{home,config,runtime,data,tmp,ws}
  cp "$BASE_DB" "$r/data/caps.db"
  echo "$r"
}
run_env() {
  local r=$1
  export HOME="$r/home" XDG_CONFIG_HOME="$r/config" XDG_RUNTIME_DIR="$r/runtime" XDG_DATA_HOME="$r/data" TMPDIR="$r/tmp"
  export WRIGHT_SDE_DB_PATH="$r/data/caps.db" WRIGHT_SDE_PREMISE_PATH="$r/data/default.premise.conf" WRIGHT_SDE_DATA_DIR="$r/data"
  export QT_QPA_PLATFORM=offscreen
}
wait_ready() {
  local s=$1
  for _ in $(seq 1 150); do [ -S "$s" ] && [ -f "$s.token" ] && return 0; sleep 0.05; done
  return 1
}

case_stale_socket_token() {
  echo "=== CASE stale_socket_token ==="
  local r; r=$(new_root stale_sock_tok); run_env "$r"
  local s="$r/runtime/wright-sde.sock"
  printf 'stale-socket-marker\n' > "$s"
  printf 'garbage-token\n' > "$s.token"; chmod 0666 "$s.token"
  "$B" --socket "$s" --db "$r/data/caps.db" --shm /wright-k1-stale >"$r/k.out" 2>"$r/k.err" &
  local p=$!
  wait_ready "$s"; local ready=$?
  echo "ROOT=$r PID=$p READY=$ready"
  stat -c '%a %F %s %n' "$s" "$s.token" "$s.audit.jsonl"
  if grep -q 'garbage-token' "$s.token" 2>/dev/null; then echo "stale_token_content_preserved=YES"; else echo "stale_token_content_replaced=YES"; fi
  python3 "$RPC" --socket "$s" --method ping --timeout 2
  kill -TERM "$p"; wait "$p"; echo "EXIT_AFTER_TERM=$?"
  ls -la "$r/runtime"
  cat "$r/k.out"; cat "$r/k.err"
}

case_corrupt_audit() {
  echo "=== CASE corrupt_audit_journal ==="
  local r; r=$(new_root corrupt_audit); run_env "$r"
  local s="$r/runtime/wright-sde.sock"
  printf 'not-json\n' > "$s.audit.jsonl"; chmod 0600 "$s.audit.jsonl"
  local before; before=$(sha256sum "$s.audit.jsonl" | awk '{print $1}')
  "$B" --socket "$s" --db "$r/data/caps.db" --shm /wright-k1-audit >"$r/k.out" 2>"$r/k.err" &
  local p=$!
  wait_ready "$s"; local ready=$?
  echo "ROOT=$r PID=$p READY=$ready"
  echo "audit_before_sha=$before size=$(stat -c %s "$s.audit.jsonl")"
  python3 "$RPC" --socket "$s" --method ping --timeout 2
  python3 "$RPC" --socket "$s" --method shell_spawn --params "{\"cols\":80,\"rows\":24,\"cwd\":\"$r/ws\"}"
  sleep 0.3
  local after; after=$(sha256sum "$s.audit.jsonl" | awk '{print $1}')
  echo "audit_after_sha=$after size=$(stat -c %s "$s.audit.jsonl")"
  echo "kerneld_stderr_bytes=$(wc -c < "$r/k.err")"
  cat "$r/k.out"; cat "$r/k.err"
  kill -TERM "$p"; wait "$p"; echo "EXIT_AFTER_TERM=$?"
  ls -la "$r/runtime"
}

case_sock_is_dir() {
  echo "=== CASE socket_path_is_directory ==="
  local r; r=$(new_root sock_dir); run_env "$r"
  local s="$r/runtime/wright-sde.sock"
  mkdir -p "$s"
  timeout 5 "$B" --socket "$s" --db "$r/data/caps.db" --shm /wright-k1-sockdir >"$r/k.out" 2>"$r/k.err"
  echo "ROOT=$r EXIT=$?"
  echo "stdout:"; cat "$r/k.out"; echo "stderr:"; cat "$r/k.err"
  ls -la "$r/runtime"
}

case_token_symlink() {
  echo "=== CASE token_path_is_symlink ==="
  local r; r=$(new_root tok_symlink); run_env "$r"
  local s="$r/runtime/wright-sde.sock"
  printf 'K1_WE_SHOULD_NOT_TOUCH_THIS\n' > "$r/target-marker.txt"
  ln -s "$r/target-marker.txt" "$s.token"
  timeout 5 "$B" --socket "$s" --db "$r/data/caps.db" --shm /wright-k1-symlink >"$r/k.out" 2>"$r/k.err"
  echo "ROOT=$r EXIT=$?"
  echo "stdout:"; cat "$r/k.out"; echo "stderr:"; cat "$r/k.err"
  ls -la "$r/runtime"
  echo "target=$(cat "$r/target-marker.txt")"
}

case_token_is_dir() {
  echo "=== CASE token_path_is_directory ==="
  local r; r=$(new_root tok_dir); run_env "$r"
  local s="$r/runtime/wright-sde.sock"
  mkdir -p "$s.token"
  timeout 5 "$B" --socket "$s" --db "$r/data/caps.db" --shm /wright-k1-tokdir >"$r/k.out" 2>"$r/k.err"
  echo "ROOT=$r EXIT=$?"
  echo "stdout:"; cat "$r/k.out"; echo "stderr:"; cat "$r/k.err"
  find "$r/runtime" -maxdepth 1 -printf '%f %y %m %s\n' | sort
}

case_unwritable_dir() {
  echo "=== CASE unwritable_runtime_dir ==="
  local r; r=$(new_root unwritable); run_env "$r"
  chmod 0500 "$r/runtime"
  local s="$r/runtime/wright-sde.sock"
  timeout 5 "$B" --socket "$s" --db "$r/data/caps.db" --shm /wright-k1-unwritable >"$r/k.out" 2>"$r/k.err"
  echo "ROOT=$r EXIT=$?"
  echo "stdout:"; cat "$r/k.out"; echo "stderr:"; cat "$r/k.err"
  chmod 0700 "$r/runtime"
  ls -la "$r/runtime"
}

case_stale_socket_token
case_corrupt_audit
case_sock_is_dir
case_token_symlink
case_token_is_dir
case_unwritable_dir
