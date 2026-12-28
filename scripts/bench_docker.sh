#!/usr/bin/env bash
set -euo pipefail
export LC_NUMERIC=C
# Git Bash must translate host paths (cidfiles) but leave container commands intact.
if [[ "$OSTYPE" == msys* ]]; then
  export MSYS2_ARG_CONV_EXCL="${MSYS2_ARG_CONV_EXCL:+$MSYS2_ARG_CONV_EXCL;}/bin/sh;/usr/local/bin/relayx-bench;for "
fi

# Single-node Docker benchmark suite comparing RelayX vs EMQX (S2-S8)
# Usage: ./scripts/bench_docker.sh <relayx|emqx> [--cpus 4] [--memory 2g] [--network mqtt-bench-net] [--out file.json]

BROKER_KIND=""
NETWORK="mqtt-bench-net"
CPUS="4"
MEMORY="2g"
OUT_FILE=""
BENCH_IMAGE="relayx:latest"

usage() {
  cat <<EOF
Usage: $0 <relayx|emqx> [options]
       $0 --broker <relayx|emqx> [options]
  --broker <relayx|emqx>  Broker under test (required)
  --network <NAME>        Docker bridge network (default: mqtt-bench-net)
  --cpus <N>              Container CPU limit (default: 4)
  --memory <MEM>          Container memory limit (default: 2g)
  --image <IMG>           RelayX Docker image (default: relayx:latest)
  --out <FILE>            Output JSON path (default: bench_results_docker_<broker>.json)
  -h, --help              Show this help
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --broker|--network|--cpus|--memory|--image|--out)
      if [[ $# -lt 2 ]]; then echo "Missing value for $1" >&2; exit 1; fi
      ;;
  esac
  case "$1" in
    --broker) BROKER_KIND="$2"; shift 2 ;;
    --network) NETWORK="$2"; shift 2 ;;
    --cpus) CPUS="$2"; shift 2 ;;
    --memory) MEMORY="$2"; shift 2 ;;
    --image) BENCH_IMAGE="$2"; shift 2 ;;
    --out) OUT_FILE="$2"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    relayx|emqx)
      if [[ -z "$BROKER_KIND" ]]; then BROKER_KIND="$1"; shift; else echo "Unexpected arg: $1" >&2; usage; exit 1; fi
      ;;
    *) echo "Unknown argument: $1" >&2; usage; exit 1 ;;
  esac
done

if [[ "$BROKER_KIND" != "relayx" && "$BROKER_KIND" != "emqx" ]]; then
  echo "Error: broker must be 'relayx' or 'emqx'." >&2
  usage
  exit 1
fi

if [[ -z "$OUT_FILE" ]]; then
  OUT_FILE="bench_results_docker_${BROKER_KIND}.json"
fi

# Docker accepts fractional CPU limits, but RelayX requires a positive integer.
WORKERS="$(awk -v cpus="$CPUS" 'BEGIN {
  if (cpus !~ /^[0-9]*[.]?[0-9]+$/ || cpus + 0 <= 0) exit 1
  print int(cpus) + (cpus > int(cpus))
}')" || { echo "Invalid CPU limit: $CPUS" >&2; exit 1; }
RUN_ID="$$-$RANDOM-$RANDOM"

if ! command -v python3 >/dev/null 2>&1 && ! command -v jq >/dev/null 2>&1; then
  echo "Error: either python3 or jq is required to assemble JSON results." >&2
  exit 1
fi

CONTAINER_NAME="bench-broker-${BROKER_KIND}-${RUN_ID}"
TARGET="${CONTAINER_NAME}:1883"
TMP_DIR="$(mktemp -d)"

# Docker writes the ID on creation, including when a later start step fails.
cleanup() {
  local file id
  for file in "$TMP_DIR"/*.cid; do
    [[ -s "$file" ]] || continue
    id="$(cat "$file")"
    if [[ "$id" =~ ^[0-9a-f]{64}$ ]]; then
      docker rm -f "$id" >/dev/null 2>&1 || true
    fi
  done
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

now_ms() {
  if command -v python3 >/dev/null 2>&1; then
    python3 -c 'import time; print(int(time.time() * 1000))'
  else
    jq -n 'now * 1000 | floor'
  fi
}

parse_mem_mb() {
  awk '{
    split($0, a, "/");
    u = a[1];
    gsub(/^[[:space:]]+|[[:space:]]+$/, "", u);
    if (match(u, /^([0-9.]+)GiB$/)) { sub(/GiB$/, "", u); printf "%.2f\n", u * 1024.0; exit }
    if (match(u, /^([0-9.]+)MiB$/)) { sub(/MiB$/, "", u); printf "%.2f\n", u + 0; exit }
    if (match(u, /^([0-9.]+)KiB$/)) { sub(/KiB$/, "", u); printf "%.2f\n", u / 1024.0; exit }
    if (match(u, /^([0-9.]+)GB$/))  { sub(/GB$/, "", u);  printf "%.2f\n", u * 953.674; exit }
    if (match(u, /^([0-9.]+)MB$/))  { sub(/MB$/, "", u);  printf "%.2f\n", u * 0.953674; exit }
    if (match(u, /^([0-9.]+)kB$/))  { sub(/kB$/, "", u);  printf "%.2f\n", u / 1048.576; exit }
    if (match(u, /^([0-9.]+)B$/))   { sub(/B$/, "", u);   printf "%.2f\n", u / 1048576.0; exit }
    print "0.00";
  }'
}

get_container_mem_mb() {
  local raw
  raw="$(docker stats --no-stream --format "{{.MemUsage}}" "$1" 2>/dev/null || true)"
  if [[ -z "$raw" ]]; then echo "0.00"; else printf '%s\n' "$raw" | parse_mem_mb; fi
}

get_container_cpu_pct() {
  local raw
  raw="$(docker stats --no-stream --format "{{.CPUPerc}}" "$1" 2>/dev/null || true)"
  if [[ -z "$raw" ]]; then
    echo "0.0"
  else
    printf '%s\n' "$raw" | awk '{ gsub(/%| /, "", $0); printf "%.1f\n", $0 + 0 }'
  fi
}

float_gt() {
  awk -v a="$1" -v b="$2" 'BEGIN { exit !(a + 0 > b + 0) }'
}

json_add_fields() {
  local raw_json="$1"
  shift
  if command -v jq >/dev/null 2>&1; then
    local cur="$raw_json"
    while [[ $# -ge 2 ]]; do
      cur="$(printf '%s\n' "$cur" | jq -c --arg k "$1" --argjson v "$2" '.[$k] = $v')"
      shift 2
    done
    printf '%s\n' "$cur"
  else
    python3 -c '
import json, sys
obj = json.loads(sys.argv[1])
args = sys.argv[2:]
for i in range(0, len(args), 2):
    obj[args[i]] = float(args[i + 1])
print(json.dumps(obj))
' "$raw_json" "$@"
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
    printf '%s\n' "$raw_json" | jq -r ".$field" | tr -d '\r'
  else
    python3 -c 'import json, sys; print(json.loads(sys.argv[1])[sys.argv[2]])' "$raw_json" "$field"
  fi
}

if ! docker network inspect "$NETWORK" >/dev/null 2>&1; then
  docker network create "$NETWORK" >/dev/null || docker network inspect "$NETWORK" >/dev/null
fi

echo "Starting Docker container ${CONTAINER_NAME} (cpus=${CPUS}, mem=${MEMORY})..."
T_START="$(now_ms)"
if [[ "$BROKER_KIND" == "emqx" ]]; then
  EMQX_IMAGE="${EMQX_IMAGE:-emqx/emqx:latest}"
  docker run -d --cidfile "$TMP_DIR/$CONTAINER_NAME.cid" --name "$CONTAINER_NAME" --network "$NETWORK" \
    --cpus="$CPUS" --memory="$MEMORY" \
    -e EMQX_LOG__CONSOLE__LEVEL=error \
    -e EMQX_DASHBOARD__LISTENERS__HTTP__BIND=18083 \
    "$EMQX_IMAGE" >/dev/null
else
  docker run -d --cidfile "$TMP_DIR/$CONTAINER_NAME.cid" --name "$CONTAINER_NAME" --network "$NETWORK" \
    --cpus="$CPUS" --memory="$MEMORY" \
    "$BENCH_IMAGE" \
    --listen 0.0.0.0:1883 --stats-addr 127.0.0.1:18083 --workers "$WORKERS" --max-inflight 32 --log-level warn >/dev/null
fi

PROBE_CMD="for i in \$(seq 1 600); do out=\$(/usr/local/bin/relayx-bench -H ${TARGET} -V 4 --json conn -c 1 --concurrency 1 --hold-secs 0 2>/dev/null || true); if echo \"\$out\" | grep -q 'clients_connected.:1,'; then echo READY; exit 0; fi; sleep 0.1; done; exit 1"
if ! STARTUP_RAW="$(docker run --rm --cidfile "$TMP_DIR/probe-$RUN_ID.cid" --network "$NETWORK" --entrypoint /bin/sh "$BENCH_IMAGE" -c "$PROBE_CMD")" || [[ "$STARTUP_RAW" != *READY* ]]; then
  docker logs "$CONTAINER_NAME" || true
  echo "Error: container ${CONTAINER_NAME} failed to accept MQTT connections" >&2
  exit 1
fi

T_END="$(now_ms)"
STARTUP_MS="$(awk -v s="$T_START" -v e="$T_END" 'BEGIN { printf "%.1f", (e - s) }')"
sleep 2
IDLE_MEM_MB="$(get_container_mem_mb "$CONTAINER_NAME")"
echo "[${BROKER_KIND}] Ready in ${STARTUP_MS}ms | Idle Mem: ${IDLE_MEM_MB} MiB"

cat > "$OUT_FILE" <<EOF
{
    "target": "docker-${BROKER_KIND}",
    "cpus": "${CPUS}",
    "memory_limit": "${MEMORY}",
    "startup_ms": ${STARTUP_MS},
    "idle_mem_mb": ${IDLE_MEM_MB},
    "scenarios": {}
}
EOF

# S2: Connection Rate (CPS) & 2000 Concurrent Connections Memory
echo "[${BROKER_KIND}] Running S2: conn (2000 clients, hold 6s)..."
S2_OUT="${TMP_DIR}/s2.out"
docker run --rm --cidfile "$TMP_DIR/s2.cid" --network "$NETWORK" --entrypoint /usr/local/bin/relayx-bench "$BENCH_IMAGE" \
  -H "$TARGET" -V 4 --json conn -c 2000 --concurrency 200 --hold-secs 6 > "$S2_OUT" &
JOB_PID=$!

MEM_2K="0.00"
for _ in $(seq 1 12); do
  sleep 0.7
  if ! kill -0 "$JOB_PID" 2>/dev/null; then break; fi
  M="$(get_container_mem_mb "$CONTAINER_NAME")"
  if float_gt "$M" "$MEM_2K"; then MEM_2K="$M"; fi
done
wait "$JOB_PID"

S2_RAW="$(tail -n 1 "$S2_OUT")"
S2_JSON="$(json_add_fields "$S2_RAW" "mem_at_2000_conns_mb" "$MEM_2K")"
json_set_scenario "$OUT_FILE" "s2_conn_2k" "$S2_JSON"
printf '  CPS=%.0f/s | connected=%s/%s | p50=%sus p99=%sus | Mem@2k=%sMiB\n' \
  "$(json_get_field "$S2_JSON" cps)" \
  "$(json_get_field "$S2_JSON" clients_connected)" \
  "$(json_get_field "$S2_JSON" clients_target)" \
  "$(json_get_field "$S2_JSON" connect_p50_us)" \
  "$(json_get_field "$S2_JSON" connect_p99_us)" \
  "$MEM_2K"

sleep 2

run_docker_pubsub() {
  local key="$1"
  local label="$2"
  shift 2
  echo "[${BROKER_KIND}] Running ${key}: ${label}..."
  local out_file="${TMP_DIR}/${key}.out"
  docker run --rm --cidfile "$TMP_DIR/$key.cid" --network "$NETWORK" --entrypoint /usr/local/bin/relayx-bench "$BENCH_IMAGE" "$@" > "$out_file" &
  local job_pid=$!

  local peak_mem="0.00"
  local peak_cpu="0.0"
  while kill -0 "$job_pid" 2>/dev/null; do
    sleep 1.2
    if ! kill -0 "$job_pid" 2>/dev/null; then break; fi
    local m c
    m="$(get_container_mem_mb "$CONTAINER_NAME")"
    c="$(get_container_cpu_pct "$CONTAINER_NAME")"
    if float_gt "$m" "$peak_mem"; then peak_mem="$m"; fi
    if float_gt "$c" "$peak_cpu"; then peak_cpu="$c"; fi
  done
  wait "$job_pid"

  local raw_json merged_json
  raw_json="$(tail -n 1 "$out_file")"
  merged_json="$(json_add_fields "$raw_json" "peak_mem_mb" "$peak_mem" "peak_cpu_pct" "$peak_cpu")"
  json_set_scenario "$OUT_FILE" "$key" "$merged_json"
  printf '  pub=%.0f/s recv=%.0f/s | p50=%sus p95=%sus p99=%sus | peakMem=%sMiB peakCPU=%s%%\n' \
    "$(json_get_field "$merged_json" pub_rate)" \
    "$(json_get_field "$merged_json" recv_rate)" \
    "$(json_get_field "$merged_json" lat_p50_us)" \
    "$(json_get_field "$merged_json" lat_p95_us)" \
    "$(json_get_field "$merged_json" lat_p99_us)" \
    "$peak_mem" "$peak_cpu"
  sleep 2
}

run_docker_pubsub "s3_qos0_pair" "QoS 0 1:1 Peak (50p/50s, 64B, v3.1.1)" \
  -H "$TARGET" -V 4 --json pubsub --mode pair \
  -p 50 -s 50 -q 0 -S 64 --batch 32 --warmup-secs 2 -d 8

run_docker_pubsub "s4_qos1_pair" "QoS 1 1:1 Peak (50p/50s, 64B, inflight=32, v3.1.1)" \
  -H "$TARGET" -V 4 --json pubsub --mode pair \
  -p 50 -s 50 -q 1 -S 64 --inflight 32 --warmup-secs 2 -d 8

run_docker_pubsub "s5_qos0_fanout" "QoS 0 Fan-Out (1p -> 50s, 64B, v3.1.1)" \
  -H "$TARGET" -V 4 --json pubsub --mode fanout \
  -p 1 -s 50 -q 0 -S 64 --batch 8 --warmup-secs 2 -d 8

run_docker_pubsub "s6_wildcard" "Wildcard +/+ 1:1 Routing (50p/50s, QoS 1, inflight=32, 64B, v3.1.1)" \
  -H "$TARGET" -V 4 --json pubsub --mode wildcard \
  -p 50 -s 50 -q 1 -S 64 --inflight 32 --warmup-secs 2 -d 8

run_docker_pubsub "s7_shared_v5" "MQTT 5.0 Shared Sub (20p/20s, QoS 1, 64B)" \
  -H "$TARGET" -V 5 --json pubsub --mode shared \
  -p 20 -s 20 -q 1 -S 64 --inflight 32 --warmup-secs 2 -d 8

run_docker_pubsub "s8_latency_v5" "MQTT 5.0 Controlled E2E Latency (20p/20s, 10k msg/s, QoS 1, 256B)" \
  -H "$TARGET" -V 5 --json pubsub --mode pair \
  -p 20 -s 20 -q 1 -S 256 -r 500 --warmup-secs 2 -d 8

echo "Saved Docker benchmark results to ${OUT_FILE}"
