# Cloud-Native Deployment, Observability & Benchmarks

> **Language**: **English** | [简体中文](zh-CN/deployment-and-benchmarks.md) · [Documentation Hub](README.md)

This guide covers Docker images, Docker Compose stacks, the Kubernetes Helm Chart, the pure-Rust Kubernetes Operator, Prometheus/Grafana observability, full benchmark results vs EMQX, and `relayx-bench` load & soak testing.

---

## 1. Docker & Docker Compose Deployments

### 1.1 Multi-Stage Production Dockerfile

[`Dockerfile`](../Dockerfile) builds `relayx`, `relayx-ctl`, and `relayx-bench` on `rust:1-slim-bookworm` and packages them into `debian:bookworm-slim` with a built-in `/healthz` `HEALTHCHECK`:

```bash
docker build -t relayx:latest .
docker run -d --name relayx \
  -p 1883:1883 -p 8083:8083 -p 18083:18083 \
  -v relayx-data:/var/lib/relayx/data \
  relayx:latest --listen 0.0.0.0:1883 --ws-listen 0.0.0.0:8083 --stats-addr 0.0.0.0:18083 --data-dir /var/lib/relayx/data
```

### 1.2 5-Node Production Cluster + Prometheus + Grafana (`deploy/docker-compose.prod.yml`)

Launches **3 Core Raft nodes** (`core1..3` with persistent volumes + `--core-voters`) + **2 stateless Replicants** (`rep1`, `rep2`) + **Prometheus** (`:9090`, 15d retention, 15 alerting rules in [`deploy/prometheus/alerts.yaml`](../deploy/prometheus/alerts.yaml)) + **Grafana** (`:3000`, auto-provisioned 16-panel dashboard [`deploy/grafana/relayx-dashboard.json`](../deploy/grafana/relayx-dashboard.json)):

```bash
docker compose -f deploy/docker-compose.prod.yml up -d --build
```

### 1.3 External Middleware Integration Stack (`deploy/docker-compose.integration.yml`)

Spins up health-checked **Redis 7**, **PostgreSQL 16**, **MySQL 8**, **RabbitMQ 3**, **NATS 2 (JetStream)**, and **MinIO (S3)** alongside RelayX for end-to-end AuthN/AuthZ, Data Bridge, and Gateway testing:

```bash
docker compose -f deploy/docker-compose.integration.yml up -d --build
```

---

## 2. Kubernetes Production Deployment

### 2.1 Helm Chart (`deploy/helm/relayx/`)

Includes `statefulset-core.yaml` (3 Core OpenRaft pods with 20 GiB PVC & soft anti-affinity), `deployment-replicant.yaml` (stateless edge pods), `hpa-replicant.yaml` (`autoscaling/v2`, 2–20 replicas @ 70% CPU / 80% Memory), `pdb.yaml` (Core `minAvailable: 2`, Replicant `minAvailable: 1`), `networkpolicy.yaml`, `service-headless.yaml` (DNS A/SRV peer discovery), `service-mqtt.yaml` (TCP & UDP LoadBalancer + ClusterIP dashboard), `servicemonitor.yaml`, and hardened non-root read-only rootfs security contexts.

```bash
helm install relayx ./deploy/helm/relayx \
  --namespace mqtt --create-namespace \
  --set image.repository=ghcr.io/your-org/relayx \
  --set image.tag=0.2.0 \
  --set config.dashboard.adminPassword=strong-password \
  --set config.dashboard.jwtSecret=strong-jwt-secret
```

### 2.2 Pure-Rust Kubernetes Operator (`deploy/operator/`)

RelayX ships a native Kubernetes controller right inside `relayx-ctl operator` reconciling `apps.relayx.io/v1alpha1` **`RelayXCluster`** custom resources (short names `rx`, `rxc`)—automating Core StatefulSet, Replicant Deployment, Headless Service, ConfigMap, Raft-quorum-safe rolling upgrades, and dynamic OpenRaft §6 voter membership:

```bash
kubectl apply -f deploy/operator/crd-relayxcluster.yaml
kubectl apply -f deploy/operator/operator-rbac-deployment.yaml
```

Example `RelayXCluster` manifest:

```yaml
apiVersion: apps.relayx.io/v1alpha1
kind: RelayXCluster
metadata:
  name: prod-iot
  namespace: mqtt
spec:
  image: relayx:0.2.0
  core_replicas: 3
  replicant_replicas: 2
  storage_size: 20Gi
  upgrade_strategy: RollingUpdate
  mqtt_port: 1883
  cluster_port: 5369
  management_port: 18083
```

---

## 3. Comprehensive Performance Benchmarks vs EMQX

All results below are taken verbatim from the raw JSON reports committed in the repository root (`bench_results_docker_rust-emqx.json`, `bench_results_docker_emqx.json`, `bench_results_cluster3_rust-emqx.json`, `bench_results_cluster3_emqx.json`, `bench_results_native.json`). Every scenario runs a 2s warmup followed by an 8s measurement window using `relayx-bench` with HDR microsecond latency histograms.

### 3.1 Single-Node Docker Head-to-Head (4 vCPU, 2 GiB RAM)

Reproduce on Linux via `./scripts/bench_docker.sh relayx` and `./scripts/bench_docker.sh emqx` (or Windows `pwsh scripts/bench_docker.ps1 -BrokerKind relayx|emqx`).

| Scenario | RelayX | EMQX (`emqx/emqx:latest`) | Speedup / Savings |
|---|---:|---:|---:|
| Cold Startup | **1,116 ms** | 9,030 ms | **8.1x faster** |
| Idle Memory | **0.86 MiB** | 396.4 MiB | **460x smaller** |
| S2: 2,000 Clients Connect (CPS / p50 / p99 / Mem) | **4,210/s** · 11.9 ms · 194.7 ms · **18.88 MiB** | 4,114/s · 13.6 ms · 209.8 ms · 399.9 MiB | **21.2x less RAM** |
| S3: QoS 0 1:1 (50p/50s, 64 B, v3.1.1) | **7,189,234 recv/s** (38.35 MiB) | 478,863 recv/s (397.5 MiB) | **15.0x** |
| S4: QoS 1 1:1 (50p/50s, 64 B, inflight 32) | **2,914,473 recv/s** (p50 5.1 ms, 12.64 MiB) | 114,777 recv/s (p50 47.9 ms, 448.7 MiB) | **25.4x** |
| S5: QoS 0 Fan-Out (1p → 50s, 64 B) | **11,312,519 recv/s** (28.84 MiB) | 978,900 recv/s (401.3 MiB) | **11.6x** |
| S6: Wildcard `+/+` QoS 1 (50p/50s, 64 B) | **2,332,685 recv/s** (p50 2.7 ms, 9.31 MiB) | 115,661 recv/s (p50 67.8 ms, 450.6 MiB) | **20.2x** |
| S7: MQTT 5.0 Shared Sub QoS 1 (20p/20s) | **2,012,137 recv/s** (p50 0.47 ms, 13.22 MiB) | 112,409 recv/s (p50 8.42 ms, 422.0 MiB) | **17.9x** |
| S8: Controlled E2E Latency (10k/s QoS 1, 256 B, v5) | **p50 168 µs · p99 372 µs · p999 660 µs** (23.1% CPU, 12.7 MiB) | p50 271 µs · p99 652 µs · p999 1,116 µs (75.2% CPU, 387.5 MiB) | **1.8x lower p99, 3.3x less CPU** |

### 3.2 3-Node Docker Cluster Head-to-Head (2 vCPU, 1.5 GiB per Node = 6 vCPU Total)

Reproduce on Linux via `./scripts/bench_cluster_3node.sh relayx` and `./scripts/bench_cluster_3node.sh emqx` (or Windows `pwsh scripts/bench_cluster_3node.ps1 -ClusterKind relayx|emqx`).
*Topology note*: RelayX runs **1 Core + 2 Replicants**; EMQX OSS runs **3 Core** nodes (EMQX restricts the Replicant role to Enterprise). In pure cross-node saturation tests (`c2`/`c3`), publishers push unbounded traffic into `rep1` while subscribers consume on `rep2`, so both `pub_rate` and delivered `recv_rate` are reported transparently.

| Scenario | RelayX (3 Nodes) | EMQX (3 Nodes) | Speedup / Savings |
|---|---:|---:|---:|
| Cluster Ready Time | **4.79 s** | 10.39 s | **2.2x faster** |
| Total Idle Memory (3 Nodes) | **3.58 MiB** | 673.4 MiB | **188x smaller** |
| C2: 100% Cross-Node QoS 0 (30p@rep1 → 30s@rep2) | **1,328,904 recv/s** (pub 2.63M/s, 49.76 MiB) | 93,535 recv/s (pub 113k/s, 964.8 MiB) | **14.2x recv, 19.4x less RAM** |
| C3: 100% Cross-Node QoS 1 (30p@rep1 → 30s@rep2) | **786,194 recv/s** (pub 1.70M/s, 38.89 MiB) | 59,518 recv/s (pub 64k/s, 811.9 MiB) | **13.2x recv, 20.9x less RAM** |
| C4: 3-Node Balanced Mesh QoS 1 (60p/60s, v5) | **3,010,164 recv/s** (p50 6.45 ms, 34.55 MiB) | 125,867 recv/s (p50 13.10 ms, 802.8 MiB) | **23.9x recv, 23.2x less RAM** |
| C5: 100% Cross-Node E2E Latency (6k/s QoS 1, 256 B, v5) | **p50 249 µs · p99 547 µs** (24.5% CPU, 33.56 MiB) | p50 535 µs · p99 1,600 µs (104.6% CPU, 778.9 MiB) | **2.9x lower p99, 4.3x less CPU** |

### 3.3 Native Baseline (4 Workers, `scripts/bench_native.sh` / `scripts/bench_native.ps1`)

| Metric / Scenario | Native Result |
|---|---|
| Cold Startup / Idle RSS | **675 ms** / **5.40 MiB** |
| 2,000 Connections (CPS / p50 / RSS@2k) | **20,219 conn/s** · 9.50 ms · **24.97 MiB** |
| QoS 0 1:1 Peak (50p/50s, 64 B) | **7,694,323 recv/s** (peak RSS 10.23 MiB) |
| QoS 0 Fan-Out (1p → 50s, 64 B) | **10,512,033 recv/s** (peak RSS 13.01 MiB) |
| QoS 1 1:1 Peak (50p/50s, 64 B) | **1,716,106 recv/s** (peak RSS 18.33 MiB) |
| Controlled E2E Latency (10k/s QoS 1, 256 B, v5) | **p50 377 µs · p99 885 µs · p999 1,124 µs** (peak RSS 9.08 MiB) |

---

## 4. Running Benchmarks & Soak Leak Detection (`relayx-bench`)

```bash
# Connection rate benchmark (2,000 clients, concurrency 200)
relayx-bench -H 127.0.0.1:1883 -V 4 conn -c 2000 --concurrency 200 --hold-secs 5

# Cross-node QoS 1 MQTT 5.0 pub/sub benchmark
relayx-bench -H rep1:1883 --sub-host rep2:1883 -V 5 pubsub --mode pair -p 30 -s 30 -q 1 -S 64 --inflight 32 -d 10

# Long-duration soak test with connection churn & automated RSS linear-regression leak detection
relayx-bench -H 127.0.0.1:1883 -V 5 soak \
  --soak-secs 600 --soak-conns 2000 --soak-pub-rate 5000 \
  --soak-churn-pct 10 --status-url http://127.0.0.1:18083/api/v5/status \
  --leak-threshold-pct 15.0 --csv-out soak-metrics.csv
```
