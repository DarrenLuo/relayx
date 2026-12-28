#!/usr/bin/env bash
set -euo pipefail
export LC_NUMERIC=C
# Git Bash must translate host paths (cidfiles) but leave container commands intact.
if [[ "$OSTYPE" == msys* ]]; then
  export MSYS2_ARG_CONV_EXCL="${MSYS2_ARG_CONV_EXCL:+$MSYS2_ARG_CONV_EXCL;}/bin/sh;/usr/local/bin/relayx-bench;for "
fi

# 3-Node Docker Cluster benchmark suite comparing RelayX (1 Core + 2 Replicants) vs EMQX (3 Core)
# Usage: ./scripts/bench_cluster_3node.sh <relayx|emqx> [--cpus-per-node 2] [--mem-per-node 1536m]

CLUSTER_KIND=""
NETWORK="mqtt-cluster-net"
CPUS_PER_NODE="2"
MEM_PER_NODE="1536m"
OUT_FILE=""
BENCH_IMAGE="relayx:latest"

usage() {
  cat <<EOF
Usage: $0 <relayx|emqx> [options]
       $0 --cluster <relayx|emqx> [options]
  --cluster <relayx|emqx>  Cluster implementation under test (required)
  --network <NAME>         Docker bridge network (default: mqtt-cluster-net)
  --cpus-per-node <N>      CPUs per node (default: 2)
  --mem-per-node <MEM>     Memory limit per node (default: 1536m)
  --image <IMG>            RelayX Docker image (default: relayx:latest)
  --out <FILE>             Output JSON path (default: bench_results_cluster3_<cluster>.json)
  -h, --help               Show this help
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --cluster|--network|--cpus-per-node|--mem-per-node|--image|--out)
      if [[ $# -lt 2 ]]; then echo "Missing value for $1" >&2; exit 1; fi
      ;;
  esac
  case "$1" in
    --cluster) CLUSTER_KIND="$2"; shift 2 ;;
    --network) NETWORK="$2"; shift 2 ;;
    --cpus-per-node) CPUS_PER_NODE="$2"; shift 2 ;;
    --mem-per-node) MEM_PER_NODE="$2"; shift 2 ;;
    --image) BENCH_IMAGE="$2"; shift 2 ;;
    --out) OUT_FILE="$2"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    relayx|emqx)
      if [[ -z "$CLUSTER_KIND" ]]; then CLUSTER_KIND="$1"; shift; else echo "Unexpected arg: $1" >&2; usage; exit 1; fi
      ;;
    *) echo "Unknown argument: $1" >&2; usage; exit 1 ;;
  esac
done

if [[ "$CLUSTER_KIND" != "relayx" && "$CLUSTER_KIND" != "emqx" ]]; then
  echo "Error: cluster must be 'relayx' or 'emqx'." >&2
  usage
  exit 1
fi

if [[ -z "$OUT_FILE" ]]; then
  OUT_FILE="bench_results_cluster3_${CLUSTER_KIND}.json"
fi

# Docker accepts fractional CPU limits, but RelayX requires a positive integer.
WORKERS="$(awk -v cpus="$CPUS_PER_NODE" 'BEGIN {
  if (cpus !~ /^[0-9]*[.]?[0-9]+$/ || cpus + 0 <= 0) exit 1
  print int(cpus) + (cpus > int(cpus))
}')" || { echo "Invalid CPU limit: $CPUS_PER_NODE" >&2; exit 1; }
RUN_ID="$$-$RANDOM-$RANDOM"

if ! command -v python3 >/dev/null 2>&1 && ! command -v jq >/dev/null 2>&1; then
  echo "Error: either python3 or jq is required to assemble JSON results." >&2
  exit 1
fi

PREFIX="remqx"
if [[ "$CLUSTER_KIND" == "emqx" ]]; then PREFIX="emqx"; fi

CORE_NAME="${PREFIX}-core1-${RUN_ID}"
REP1_NAME="${PREFIX}-rep1-${RUN_ID}"
REP2_NAME="${PREFIX}-rep2-${RUN_ID}"
CORE_FQDN="${CORE_NAME}.local"
REP1_FQDN="${REP1_NAME}.local"
REP2_FQDN="${REP2_NAME}.local"
ALL_NODES=("$CORE_NAME" "$REP1_NAME" "$REP2_NAME")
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

get_cluster_mem_cpu() {
  docker stats --no-stream --format "{{.MemUsage}}|{{.CPUPerc}}" "${ALL_NODES[@]}" 2>/dev/null | awk -F'|' '
    BEGIN { mem = 0.0; cpu = 0.0 }
    NF >= 2 {
      split($1, a, "/");
      u = a[1];
      gsub(/^[[:space:]]+|[[:space:]]+$/, "", u);
      if (match(u, /^([0-9.]+)GiB$/))      { sub(/GiB$/, "", u); mem += u * 1024.0 }
      else if (match(u, /^([0-9.]+)MiB$/)) { sub(/MiB$/, "", u); mem += u + 0 }
      else if (match(u, /^([0-9.]+)KiB$/)) { sub(/KiB$/, "", u); mem += u / 1024.0 }
      else if (match(u, /^([0-9.]+)GB$/))  { sub(/GB$/, "", u);  mem += u * 953.674 }
      else if (match(u, /^([0-9.]+)MB$/))  { sub(/MB$/, "", u);  mem += u * 0.953674 }
      else if (match(u, /^([0-9.]+)kB$/))  { sub(/kB$/, "", u);  mem += u / 1048.576 }
      c = $2;
      gsub(/%| /, "", c);
      cpu += c + 0;
    }
    END { printf "%.2f %.1f\n", mem, cpu }
  '
}

float_gt() {
  awk -v a="$1" -v b="$2" 'BEGIN { exit !(a + 0 > b + 0) }'
}

json_add_fields() {
  local raw_json="$1"
  local mem="$2"
  local cpu="$3"
  if command -v jq >/dev/null 2>&1; then
    printf '%s\n' "$raw_json" | jq -c --argjson m "$mem" --argjson c "$cpu" \
      '.cluster_peak_mem_mb = $m | .cluster_peak_cpu_pct = $c'
  else
    python3 -c '
import json, sys
obj = json.loads(sys.argv[1])
obj["cluster_peak_mem_mb"] = float(sys.argv[2])
obj["cluster_peak_cpu_pct"] = float(sys.argv[3])
print(json.dumps(obj))
' "$raw_json" "$mem" "$cpu"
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
  if command -v jq >/dev/null 2>&1; then
    printf '%s\n' "$1" | jq -r ".$2" | tr -d '\r'
  else
    python3 -c 'import json, sys; print(json.loads(sys.argv[1])[sys.argv[2]])' "$1" "$2"
  fi
}

if ! docker network inspect "$NETWORK" >/dev/null 2>&1; then
  docker network create "$NETWORK" >/dev/null || docker network inspect "$NETWORK" >/dev/null
fi

echo "Starting 3-node ${CLUSTER_KIND} cluster (${CPUS_PER_NODE}C/${MEM_PER_NODE} per node)..."
T_START="$(now_ms)"

if [[ "$CLUSTER_KIND" == "emqx" ]]; then
  EMQX_IMG="${EMQX_CLUSTER_IMAGE:-emqx/emqx:latest}"
  SEEDS="[emqx@${CORE_FQDN}]"
  docker run -d --cidfile "$TMP_DIR/$CORE_NAME.cid" --name "$CORE_NAME" --hostname "$CORE_FQDN" --network "$NETWORK" --network-alias "$CORE_FQDN" \
    --cpus="$CPUS_PER_NODE" --memory="$MEM_PER_NODE" \
    -e EMQX_NODE__NAME="emqx@${CORE_FQDN}" \
    -e EMQX_NODE__ROLE=core \
    -e EMQX_NODE__COOKIE=benchclustersecret \
    -e EMQX_CLUSTER__DISCOVERY_STRATEGY=static \
    -e EMQX_CLUSTER__STATIC__SEEDS="$SEEDS" \
    -e EMQX_LOG__CONSOLE__LEVEL=error \
    "$EMQX_IMG" >/dev/null

  for pair in "${REP1_NAME}:${REP1_FQDN}" "${REP2_NAME}:${REP2_FQDN}"; do
    rn="${pair%%:*}"
    rfqdn="${pair##*:}"
    # EMQX OSS supports multi-node clustering with role=core (replicant is Enterprise-only)
    docker run -d --cidfile "$TMP_DIR/$rn.cid" --name "$rn" --hostname "$rfqdn" --network "$NETWORK" --network-alias "$rfqdn" \
      --cpus="$CPUS_PER_NODE" --memory="$MEM_PER_NODE" \
      -e EMQX_NODE__NAME="emqx@${rfqdn}" \
      -e EMQX_NODE__ROLE=core \
      -e EMQX_NODE__COOKIE=benchclustersecret \
      -e EMQX_CLUSTER__DISCOVERY_STRATEGY=static \
      -e EMQX_CLUSTER__STATIC__SEEDS="$SEEDS" \
      -e EMQX_LOG__CONSOLE__LEVEL=error \
      "$EMQX_IMG" >/dev/null
  done
else
  docker run -d --cidfile "$TMP_DIR/$CORE_NAME.cid" --name "$CORE_NAME" --hostname "$CORE_NAME" --network "$NETWORK" \
    --cpus="$CPUS_PER_NODE" --memory="$MEM_PER_NODE" \
    "$BENCH_IMAGE" \
    --listen 0.0.0.0:1883 --stats-addr 0.0.0.0:18083 --workers "$WORKERS" --max-inflight 32 \
    --cluster --node-id "relayx@${CORE_NAME}" --role core \
    --cluster-bind 0.0.0.0:5369 --cluster-advertise "${CORE_NAME}:5369" --log-level warn >/dev/null

  for rn in "$REP1_NAME" "$REP2_NAME"; do
    docker run -d --cidfile "$TMP_DIR/$rn.cid" --name "$rn" --hostname "$rn" --network "$NETWORK" \
      --cpus="$CPUS_PER_NODE" --memory="$MEM_PER_NODE" \
      "$BENCH_IMAGE" \
      --listen 0.0.0.0:1883 --stats-addr 0.0.0.0:18083 --workers "$WORKERS" --max-inflight 32 \
      --cluster --node-id "relayx@${rn}" --role replicant \
      --cluster-bind 0.0.0.0:5369 --cluster-advertise "${rn}:5369" \
      --seeds "${CORE_NAME}:5369" --log-level warn >/dev/null
  done
fi

PROBE_CMD="for h in ${CORE_NAME}:1883 ${REP1_NAME}:1883 ${REP2_NAME}:1883; do ok=0; for i in \$(seq 1 150); do out=\$(/usr/local/bin/relayx-bench -H \$h -V 4 --json conn -c 1 --concurrency 1 --hold-secs 0 2>/dev/null || true); if echo \"\$out\" | grep -q 'clients_connected.:1,'; then ok=1; break; fi; sleep 0.3; done; if [ \$ok -eq 0 ]; then exit 1; fi; done; echo ALL_READY"
if ! READY_OUT="$(docker run --rm --cidfile "$TMP_DIR/probe-$RUN_ID.cid" --network "$NETWORK" --entrypoint /bin/sh "$BENCH_IMAGE" -c "$PROBE_CMD")" || [[ "$READY_OUT" != *ALL_READY* ]]; then
  for n in "${ALL_NODES[@]}"; do
    echo "=== LOGS ${n} ==="
    docker logs --tail 30 "$n" || true
  done
  echo "Error: 3-node ${CLUSTER_KIND} cluster did not become ready" >&2
  exit 1
fi

if [[ "$CLUSTER_KIND" == "emqx" ]]; then
  for _ in $(seq 1 30); do
    ST="$(docker exec "$CORE_NAME" emqx ctl cluster status 2>/dev/null || true)"
    if [[ "$ST" == *"$REP1_NAME"* && "$ST" == *"$REP2_NAME"* ]]; then break; fi
    sleep 1
  done
  echo "EMQX cluster status:"
  docker exec "$CORE_NAME" emqx ctl cluster status 2>/dev/null || true
else
  sleep 3
fi

T_END="$(now_ms)"
STARTUP_MS="$(awk -v s="$T_START" -v e="$T_END" 'BEGIN { printf "%.1f", (e - s) }')"
read -r IDLE_TOTAL_MEM _ <<< "$(get_cluster_mem_cpu)"
echo "[${CLUSTER_KIND} 3-Node] Ready in ${STARTUP_MS}ms | Total Idle Mem (3 nodes): ${IDLE_TOTAL_MEM} MiB"

TOPOLOGY="1-core + 2-replicants"
if [[ "$CLUSTER_KIND" == "emqx" ]]; then TOPOLOGY="3-core"; fi

cat > "$OUT_FILE" <<EOF
{
    "target": "docker-cluster3-${CLUSTER_KIND}",
    "nodes": 3,
    "topology": "${TOPOLOGY}",
    "cpus_per_node": "${CPUS_PER_NODE}",
    "mem_per_node": "${MEM_PER_NODE}",
    "cluster_ready_ms": ${STARTUP_MS},
    "idle_total_mem_mb": ${IDLE_TOTAL_MEM},
    "scenarios": {}
}
EOF

run_cluster_bench() {
  local key="$1"
  local label="$2"
  shift 2
  echo "[${CLUSTER_KIND} 3-Node] Running ${key}: ${label}..."
  local out_file="${TMP_DIR}/${key}.out"
  docker run --rm --cidfile "$TMP_DIR/$key.cid" --network "$NETWORK" --entrypoint /usr/local/bin/relayx-bench "$BENCH_IMAGE" "$@" > "$out_file" &
  local job_pid=$!

  local peak_mem="0.00"
  local peak_cpu="0.0"
  while kill -0 "$job_pid" 2>/dev/null; do
    sleep 1.5
    if ! kill -0 "$job_pid" 2>/dev/null; then break; fi
    local m c
    read -r m c <<< "$(get_cluster_mem_cpu)"
    if float_gt "$m" "$peak_mem"; then peak_mem="$m"; fi
    if float_gt "$c" "$peak_cpu"; then peak_cpu="$c"; fi
  done
  wait "$job_pid"

  local raw_json merged_json
  raw_json="$(tail -n 1 "$out_file")"
  merged_json="$(json_add_fields "$raw_json" "$peak_mem" "$peak_cpu")"
  json_set_scenario "$OUT_FILE" "$key" "$merged_json"
  printf '  pub=%.0f/s recv=%.0f/s | p50=%sus p95=%sus p99=%sus | 3-node Mem=%sMiB CPU=%s%%\n' \
    "$(json_get_field "$merged_json" pub_rate)" \
    "$(json_get_field "$merged_json" recv_rate)" \
    "$(json_get_field "$merged_json" lat_p50_us)" \
    "$(json_get_field "$merged_json" lat_p95_us)" \
    "$(json_get_field "$merged_json" lat_p99_us)" \
    "$peak_mem" "$peak_cpu"
  sleep 2
}

REP1="${REP1_NAME}:1883"
REP2="${REP2_NAME}:1883"
MESH_PUB=("${CORE_NAME}:1883" "$REP1" "$REP2")
MESH_SUB=("$REP1" "$REP2" "${CORE_NAME}:1883")
for ((i=0; i<60; i++)); do
  if [[ "${MESH_PUB[i%3]}" == "${MESH_SUB[i%3]}" ]]; then
    echo "Mesh pair $i must cross nodes" >&2
    exit 1
  fi
done
PUB_HOSTS="$(IFS=,; echo "${MESH_PUB[*]}")"
SUB_HOSTS="$(IFS=,; echo "${MESH_SUB[*]}")"

run_cluster_bench "c2_cross_qos0" "100% Cross-Node QoS 0 (30p@rep1 -> 30s@rep2, 64B, v3.1.1)" \
  -H "$REP1" --sub-host "$REP2" -V 4 --json pubsub --mode pair \
  -p 30 -s 30 -q 0 -S 64 --batch 32 --warmup-secs 2 -d 8

run_cluster_bench "c3_cross_qos1" "100% Cross-Node QoS 1 (30p@rep1 -> 30s@rep2, inflight=32, 64B, v3.1.1)" \
  -H "$REP1" --sub-host "$REP2" -V 4 --json pubsub --mode pair \
  -p 30 -s 30 -q 1 -S 64 --inflight 32 --warmup-secs 2 -d 8

run_cluster_bench "c4_mesh_qos1_v5" "3-Node Balanced Mesh QoS 1 (60p@all3 -> 60s@all3, inflight=32, 64B, v5.0)" \
  -H "$PUB_HOSTS" --sub-host "$SUB_HOSTS" -V 5 --json pubsub --mode pair \
  -p 60 -s 60 -q 1 -S 64 --inflight 32 --warmup-secs 2 -d 8

run_cluster_bench "c5_cross_latency_v5" "100% Cross-Node E2E Latency (12p@rep1 -> 12s@rep2, 6k msg/s, QoS 1, 256B, v5.0)" \
  -H "$REP1" --sub-host "$REP2" -V 5 --json pubsub --mode pair \
  -p 12 -s 12 -q 1 -S 256 -r 500 --warmup-secs 2 -d 8

echo "Saved 3-node cluster benchmark results to ${OUT_FILE}"
