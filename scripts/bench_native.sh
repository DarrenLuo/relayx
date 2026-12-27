#!/usr/bin/env bash
set -euo pipefail

# Native Linux benchmark suite for RelayX (S2-S8 scenarios with /proc RSS sampling)
# Usage: ./scripts/bench_native.sh [--workers 4] [--port 18830] [--stats-port 18084] [--out bench_results_native.json]

WORKERS=4
PORT=18830
STATS_PORT=18084
OUT_FILE="bench_results_native.json"

usage() {
  cat <<EOF
Usage: $0 [options]
  --workers <N>       Tokio worker threads (default: 4)
  --port <PORT>       MQTT listen port on 127.0.0.1 (default: 18830)
  --stats-port <PORT> Management/stats port on 127.0.0.1 (default: 18084)
  --out <FILE>        Output JSON file (default: bench_results_native.json)
  -h, --help          Show this help
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --workers) WORKERS="$2"; shift 2 ;;
    --port) PORT="$2"; shift 2 ;;
    --stats-port) STATS_PORT="$2"; shift 2 ;;
    --out) OUT_FILE="$2"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown argument: $1" >&2; usage; exit 1 ;;
  esac
done

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
BROKER_BIN="${ROOT_DIR}/target/release/relayx"
BENCH_BIN="${ROOT_DIR}/target/release/relayx-bench"
TARGET="127.0.0.1:${PORT}"

if [[ ! -x "$BROKER_BIN" || ! -x "$BENCH_BIN" ]]; then
  echo "Error: release binaries not found. Build first with:" >&2
  echo "  cargo build --release --bin relayx --bin relayx-bench" >&2
  exit 1
fi

if ! command -v python3 >/dev/null 2>&1 && ! command -v jq >/dev/null 2>&1; then
  echo "Error: either python3 or jq is required to assemble JSON results." >&2
  exit 1
fi

TMP_DIR="$(mktemp -d)"
BROKER_PID=""
cleanup() {
  if [[ -n "$BROKER_PID" ]] && kill -0 "$BROKER_PID" 2>/dev/null; then
    kill -9 "$BROKER_PID" 2>/dev/null || true
    wait "$BROKER_PID" 2>/dev/null || true
  fi
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT INT TERM

now_ms() {
  if command -v python3 >/dev/null 2>&1; then
    python3 -c 'import time; print(int(time.time() * 1000))'
  else
    date +%s%3N
  fi
}

get_proc_rss_mb() {
  local pid="$1"
  if [[ -r "/proc/${pid}/status" ]]; then
    awk '/^VmRSS:/ { printf "%.2f\n", $2 / 1024.0; found=1 } END { if (!found) print "0.00" }' "/proc/${pid}/status"
  else
    ps -o rss= -p "$pid" 2>/dev/null | awk '{ printf "%.2f\n", ($1 + 0) / 1024.0 }' || echo "0.00"
  fi
}

float_gt() {
  awk -v a="$1" -v b="$2" 'BEGIN { exit !(a + 0 > b + 0) }'
}

json_add_field() {
  local raw_json="$1"
  local key="$2"
  local val="$3"
  if command -v jq >/dev/null 2>&1; then
    printf '%s\n' "$raw_json" | jq -c --arg k "$key" --argjson v "$val" '.[$k] = $v'
  else
    python3 -c '
import json, sys
obj = json.loads(sys.argv[1])
obj[sys.argv[2]] = float(sys.argv[3])
print(json.dumps(obj))
' "$raw_json" "$key" "$val"
  fi
}

json_set_scenario() {
  local file="$1"
  local key="$2"
  local scenario_json="$3"
  if command -v jq >/dev/null 2>&1; then
    local tmp="${TMP_DIR}/merged.json"
    jq --arg k "$key" --argjson v "$scenario_json" '.scenarios[$k] = $v' "$file" > "$tmp"
    mv "$tmp" "$file"
  else
    python3 -c '
import json, sys
with open(sys.argv[1], "r", encoding="utf-8") as f:
    data = json.load(f)
data["scenarios"][sys.argv[2]] = json.loads(sys.argv[3])
with open(sys.argv[1], "w", encoding="utf-8") as f:
    json.dump(data, f, indent=4)
    f.write("\n")
' "$file" "$key" "$scenario_json"
  fi
}

json_get_field() {
  local raw_json="$1"
  local field="$2"
  if command -v jq >/dev/null 2>&1; then
    printf '%s\n' "$raw_json" | jq -r ".$field"
  else
    python3 -c 'import json, sys; print(json.loads(sys.argv[1])[sys.argv[2]])' "$raw_json" "$field"
  fi
}

echo "Starting native relayx on ${TARGET} (workers=${WORKERS})..."
T_START="$(now_ms)"
"$BROKER_BIN" \
  --listen "$TARGET" \
  --stats-addr "127.0.0.1:${STATS_PORT}" \
  --workers "$WORKERS" \
  --max-inflight 32 \
  --log-level warn >/dev/null 2>&1 &
BROKER_PID=$!

READY=0
for _ in $(seq 1 200); do
  if (exec 3<>"/dev/tcp/127.0.0.1/${PORT}") 2>/dev/null; then
    exec 3>&-
    READY=1
    break
  fi
  sleep 0.01
done

if [[ "$READY" -ne 1 ]]; then
  echo "Error: native relayx failed to start on ${TARGET}" >&2
  exit 1
fi

T_END="$(now_ms)"
STARTUP_MS="$(awk -v s="$T_START" -v e="$T_END" 'BEGIN { printf "%.1f", (e - s) }')"
sleep 0.3
IDLE_RSS_MB="$(get_proc_rss_mb "$BROKER_PID")"
echo "Startup: ${STARTUP_MS}ms | Idle RSS: ${IDLE_RSS_MB} MB"

cat > "$OUT_FILE" <<EOF
{
    "target": "relayx-native-linux",
    "workers": ${WORKERS},
    "startup_ms": ${STARTUP_MS},
    "idle_rss_mb": ${IDLE_RSS_MB},
    "scenarios": {}
}
EOF

# S2: Connection Rate (CPS) & 2000 Concurrent Connections Memory
echo "Running S2: conn (2000 clients, hold 5s)..."
CONN_OUT_FILE="${TMP_DIR}/s2.out"
"$BENCH_BIN" -H "$TARGET" -V 4 --json conn -c 2000 --concurrency 200 --hold-secs 5 > "$CONN_OUT_FILE" &
JOB_PID=$!

RSS_2K_MB="0.00"
for _ in $(seq 1 12); do
  sleep 0.5
  if ! kill -0 "$JOB_PID" 2>/dev/null; then break; fi
  CUR_RSS="$(get_proc_rss_mb "$BROKER_PID")"
  if float_gt "$CUR_RSS" "$RSS_2K_MB"; then RSS_2K_MB="$CUR_RSS"; fi
done
wait "$JOB_PID"

S2_RAW="$(tail -n 1 "$CONN_OUT_FILE")"
S2_JSON="$(json_add_field "$S2_RAW" "rss_at_2000_conns_mb" "$RSS_2K_MB")"
json_set_scenario "$OUT_FILE" "s2_conn_2k" "$S2_JSON"
printf '  CPS=%.0f/s | p50=%sus p99=%sus | RSS@2k=%sMB\n' \
  "$(json_get_field "$S2_JSON" cps)" \
  "$(json_get_field "$S2_JSON" connect_p50_us)" \
  "$(json_get_field "$S2_JSON" connect_p99_us)" \
  "$RSS_2K_MB"

sleep 1

run_pubsub() {
  local key="$1"
  local label="$2"
  shift 2
  echo "Running ${key}: ${label}..."
  local out_file="${TMP_DIR}/${key}.out"
  "$BENCH_BIN" "$@" > "$out_file" &
  local job_pid=$!

  local peak_rss="0.00"
  while kill -0 "$job_pid" 2>/dev/null; do
    sleep 0.5
    if ! kill -0 "$job_pid" 2>/dev/null; then break; fi
    local cur_rss
    cur_rss="$(get_proc_rss_mb "$BROKER_PID")"
    if float_gt "$cur_rss" "$peak_rss"; then peak_rss="$cur_rss"; fi
  done
  wait "$job_pid"

  local raw_json
  raw_json="$(tail -n 1 "$out_file")"
  local merged_json
  merged_json="$(json_add_field "$raw_json" "peak_rss_mb" "$peak_rss")"
  json_set_scenario "$OUT_FILE" "$key" "$merged_json"
  printf '  pub=%.0f/s recv=%.0f/s | p50=%sus p95=%sus p99=%sus | peakRSS=%sMB\n' \
    "$(json_get_field "$merged_json" pub_rate)" \
    "$(json_get_field "$merged_json" recv_rate)" \
    "$(json_get_field "$merged_json" lat_p50_us)" \
    "$(json_get_field "$merged_json" lat_p95_us)" \
    "$(json_get_field "$merged_json" lat_p99_us)" \
    "$peak_rss"
  sleep 1
}

run_pubsub "s3_qos0_pair" "QoS 0 1:1 Peak (50p/50s, 64B, v3.1.1)" \
  -H "$TARGET" -V 4 --json pubsub --mode pair \
  -p 50 -s 50 -q 0 -S 64 --batch 32 --warmup-secs 2 -d 8

run_pubsub "s4_qos1_pair" "QoS 1 1:1 Peak (50p/50s, 64B, inflight=32, v3.1.1)" \
  -H "$TARGET" -V 4 --json pubsub --mode pair \
  -p 50 -s 50 -q 1 -S 64 --inflight 32 --warmup-secs 2 -d 8

run_pubsub "s5_qos0_fanout" "QoS 0 Fan-Out (1p -> 50s, 64B, v3.1.1)" \
  -H "$TARGET" -V 4 --json pubsub --mode fanout \
  -p 1 -s 50 -q 0 -S 64 --batch 8 --warmup-secs 2 -d 8

run_pubsub "s6_wildcard" "Wildcard +/+ 1:1 Routing (50p/50s, QoS 1, inflight=32, 64B, v3.1.1)" \
  -H "$TARGET" -V 4 --json pubsub --mode wildcard \
  -p 50 -s 50 -q 1 -S 64 --inflight 32 --warmup-secs 2 -d 8

run_pubsub "s7_shared_v5" "MQTT 5.0 Shared Sub (20p/20s, QoS 1, 64B)" \
  -H "$TARGET" -V 5 --json pubsub --mode shared \
  -p 20 -s 20 -q 1 -S 64 --inflight 32 --warmup-secs 2 -d 8

run_pubsub "s8_latency_v5" "MQTT 5.0 Controlled E2E Latency (20p/20s, 10k msg/s, QoS 1, 256B)" \
  -H "$TARGET" -V 5 --json pubsub --mode pair \
  -p 20 -s 20 -q 1 -S 256 -r 500 --warmup-secs 2 -d 8

echo "Saved native benchmark results to ${OUT_FILE}"
