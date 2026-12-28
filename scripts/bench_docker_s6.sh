#!/usr/bin/env bash
set -euo pipefail
export LC_NUMERIC=C
# Git Bash must translate host paths (cidfiles) but leave container commands intact.
if [[ "$OSTYPE" == msys* ]]; then
  export MSYS2_ARG_CONV_EXCL="${MSYS2_ARG_CONV_EXCL:+$MSYS2_ARG_CONV_EXCL;}/bin/sh;/usr/local/bin/relayx-bench;for "
fi

# Standalone S6 Wildcard (+/+) QoS 1 Docker benchmark runner for RelayX & EMQX
# Usage: ./scripts/bench_docker_s6.sh [--cpus 4] [--memory 2g] [--network mqtt-bench-net]

NETWORK="mqtt-bench-net"
CPUS="4"
MEMORY="2g"
BENCH_IMAGE="relayx:latest"

usage() {
  cat <<EOF
Usage: $0 [options]
  --network <NAME>  Docker bridge network (default: mqtt-bench-net)
  --cpus <N>        Container CPU limit (default: 4)
  --memory <MEM>    Container memory limit (default: 2g)
  --image <IMG>     RelayX Docker image (default: relayx:latest)
  -h, --help        Show this help
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --network|--cpus|--memory|--image)
      if [[ $# -lt 2 ]]; then echo "Missing value for $1" >&2; exit 1; fi
      ;;
  esac
  case "$1" in
    --network) NETWORK="$2"; shift 2 ;;
    --cpus) CPUS="$2"; shift 2 ;;
    --memory) MEMORY="$2"; shift 2 ;;
    --image) BENCH_IMAGE="$2"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown argument: $1" >&2; usage; exit 1 ;;
  esac
done

# Docker accepts fractional CPU limits, but RelayX requires a positive integer.
WORKERS="$(awk -v cpus="$CPUS" 'BEGIN {
  if (cpus !~ /^[0-9]*[.]?[0-9]+$/ || cpus + 0 <= 0) exit 1
  print int(cpus) + (cpus > int(cpus))
}')" || { echo "Invalid CPU limit: $CPUS" >&2; exit 1; }
RUN_ID="$$-$RANDOM-$RANDOM"

if ! command -v python3 >/dev/null 2>&1 && ! command -v jq >/dev/null 2>&1; then
  echo "Error: either python3 or jq is required to update JSON results." >&2
  exit 1
fi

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

if ! docker network inspect "$NETWORK" >/dev/null 2>&1; then
  docker network create "$NETWORK" >/dev/null || docker network inspect "$NETWORK" >/dev/null
fi

get_container_mem_mb() {
  local raw
  raw="$(docker stats --no-stream --format "{{.MemUsage}}" "$1" 2>/dev/null || true)"
  if [[ -z "$raw" ]]; then
    echo "0.00"
  else
    printf '%s\n' "$raw" | awk '{
      split($0, a, "/"); u = a[1]; gsub(/^[[:space:]]+|[[:space:]]+$/, "", u);
      if (match(u, /^([0-9.]+)GiB$/)) { sub(/GiB$/, "", u); printf "%.2f\n", u * 1024.0; exit }
      if (match(u, /^([0-9.]+)MiB$/)) { sub(/MiB$/, "", u); printf "%.2f\n", u + 0; exit }
      if (match(u, /^([0-9.]+)KiB$/)) { sub(/KiB$/, "", u); printf "%.2f\n", u / 1024.0; exit }
      print "0.00";
    }'
  fi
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
  local mem="$2"
  local cpu="$3"
  if command -v jq >/dev/null 2>&1; then
    printf '%s\n' "$raw_json" | jq -c --argjson m "$mem" --argjson c "$cpu" '.peak_mem_mb = $m | .peak_cpu_pct = $c'
  else
    python3 -c '
import json, sys
obj = json.loads(sys.argv[1])
obj["peak_mem_mb"] = float(sys.argv[2])
obj["peak_cpu_pct"] = float(sys.argv[3])
print(json.dumps(obj))
' "$raw_json" "$mem" "$cpu"
  fi
}

patch_s6_json() {
  local file="$1"
  local broker="$2"
  local obj_json="$3"
  if [[ ! -f "$file" ]]; then
    printf '{"target":"docker-%s","cpus":"%s","memory_limit":"%s","scenarios":{}}\n' "$broker" "$CPUS" "$MEMORY" > "$file"
  fi
  if command -v jq >/dev/null 2>&1; then
    local tmp="${TMP_DIR}/patched.json"
    jq --argjson v "$obj_json" '.scenarios.s6_wildcard = $v' "$file" > "$tmp"
    mv "$tmp" "$file"
  else
    python3 -c '
import json, sys
with open(sys.argv[1], "r", encoding="utf-8") as f:
    data = json.load(f)
data.setdefault("scenarios", {})["s6_wildcard"] = json.loads(sys.argv[2])
with open(sys.argv[1], "w", encoding="utf-8") as f:
    json.dump(data, f, indent=4)
    f.write("\n")
' "$file" "$obj_json"
  fi
}

json_get_field() {
  if command -v jq >/dev/null 2>&1; then
    printf '%s\n' "$1" | jq -r ".$2" | tr -d '\r'
  else
    python3 -c 'import json, sys; print(json.loads(sys.argv[1])[sys.argv[2]])' "$1" "$2"
  fi
}

for BROKER_KIND in relayx emqx; do
  CONTAINER_NAME="bench-s6-${BROKER_KIND}-${RUN_ID}"

  if [[ "$BROKER_KIND" == "emqx" ]]; then
    EMQX_IMAGE="${EMQX_IMAGE:-emqx/emqx:latest}"
    docker run -d --cidfile "$TMP_DIR/$CONTAINER_NAME.cid" --name "$CONTAINER_NAME" --network "$NETWORK" --cpus="$CPUS" --memory="$MEMORY" \
      -e EMQX_LOG__CONSOLE__LEVEL=error "$EMQX_IMAGE" >/dev/null
  else
    docker run -d --cidfile "$TMP_DIR/$CONTAINER_NAME.cid" --name "$CONTAINER_NAME" --network "$NETWORK" --cpus="$CPUS" --memory="$MEMORY" \
      "$BENCH_IMAGE" --listen 0.0.0.0:1883 --stats-addr 127.0.0.1:18083 --workers "$WORKERS" --max-inflight 32 --log-level warn >/dev/null
  fi

  TARGET="${CONTAINER_NAME}:1883"
  PROBE_CMD="for i in \$(seq 1 600); do out=\$(/usr/local/bin/relayx-bench -H ${TARGET} -V 4 --json conn -c 1 --concurrency 1 --hold-secs 0 2>/dev/null || true); if echo \"\$out\" | grep -q 'clients_connected.:1,'; then echo READY; exit 0; fi; sleep 0.1; done; exit 1"
  if ! READY_RAW="$(docker run --rm --cidfile "$TMP_DIR/probe-$BROKER_KIND.cid" --network "$NETWORK" --entrypoint /bin/sh "$BENCH_IMAGE" -c "$PROBE_CMD")" || [[ "$READY_RAW" != *READY* ]]; then
    docker logs --tail 30 "$CONTAINER_NAME" || true
    echo "Error: ${BROKER_KIND} not ready" >&2
    exit 1
  fi
  sleep 2

  OUT_FILE="${TMP_DIR}/s6_${BROKER_KIND}.out"
  docker run --rm --cidfile "$TMP_DIR/s6-$BROKER_KIND.cid" --network "$NETWORK" --entrypoint /usr/local/bin/relayx-bench "$BENCH_IMAGE" \
    -H "$TARGET" -V 4 --json pubsub --mode wildcard \
    -p 50 -s 50 -q 1 -S 64 --inflight 32 --warmup-secs 2 -d 8 > "$OUT_FILE" &
  JOB_PID=$!

  PEAK_MEM="0.00"
  PEAK_CPU="0.0"
  while kill -0 "$JOB_PID" 2>/dev/null; do
    sleep 1.2
    if ! kill -0 "$JOB_PID" 2>/dev/null; then break; fi
    M="$(get_container_mem_mb "$CONTAINER_NAME")"
    C="$(get_container_cpu_pct "$CONTAINER_NAME")"
    if float_gt "$M" "$PEAK_MEM"; then PEAK_MEM="$M"; fi
    if float_gt "$C" "$PEAK_CPU"; then PEAK_CPU="$C"; fi
  done
  wait "$JOB_PID"

  RAW_JSON="$(tail -n 1 "$OUT_FILE")"
  MERGED_JSON="$(json_add_fields "$RAW_JSON" "$PEAK_MEM" "$PEAK_CPU")"
  patch_s6_json "bench_results_docker_${BROKER_KIND}.json" "$BROKER_KIND" "$MERGED_JSON"

  printf '[%s S6 Wildcard +/+ QoS 1] pub=%.0f/s recv=%.0f/s | p50=%sus p95=%sus p99=%sus | peakMem=%sMiB peakCPU=%s%%\n' \
    "$BROKER_KIND" \
    "$(json_get_field "$MERGED_JSON" pub_rate)" \
    "$(json_get_field "$MERGED_JSON" recv_rate)" \
    "$(json_get_field "$MERGED_JSON" lat_p50_us)" \
    "$(json_get_field "$MERGED_JSON" lat_p95_us)" \
    "$(json_get_field "$MERGED_JSON" lat_p99_us)" \
    "$PEAK_MEM" "$PEAK_CPU"

  id="$(cat "$TMP_DIR/$CONTAINER_NAME.cid")"
  if [[ "$id" =~ ^[0-9a-f]{64}$ ]]; then
    docker rm -f "$id" >/dev/null
    rm -f "$TMP_DIR/$CONTAINER_NAME.cid"
  fi
  sleep 2
done
