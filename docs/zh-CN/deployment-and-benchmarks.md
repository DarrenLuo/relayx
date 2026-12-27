# 云原生部署、可观测性与性能压测

> **语言**: [English](../deployment-and-benchmarks.md) | **简体中文** · [文档导航中心](../README.md)

本文档涵盖 Docker 镜像构建、Docker Compose 生产与集成环境、Kubernetes Helm Chart、纯 Rust Kubernetes Operator、Prometheus/Grafana 监控告警、与 EMQX 的完整实测性能对比以及 `relayx-bench` 压测与长稳内存泄漏检测用法。

---

## 1. Docker 与 Docker Compose 部署

### 1.1 多阶段生产 Dockerfile

[`Dockerfile`](../../Dockerfile) 在 `rust:1-slim-bookworm` 编译 `relayx`、`relayx-ctl` 与 `relayx-bench`，并打包至极简 `debian:bookworm-slim` 运行镜像（内置 `/healthz` `HEALTHCHECK`）：

```bash
docker build -t relayx:latest .
docker run -d --name relayx \
  -p 1883:1883 -p 8083:8083 -p 18083:18083 \
  -v relayx-data:/var/lib/relayx/data \
  relayx:latest --listen 0.0.0.0:1883 --ws-listen 0.0.0.0:8083 --stats-addr 0.0.0.0:18083 --data-dir /var/lib/relayx/data
```

### 1.2 5 节点生产集群 + Prometheus + Grafana（`deploy/docker-compose.prod.yml`）

一键拉起 **3 Core Raft 节点**（带持久化卷与 `--core-voters`）+ **2 无状态 Replicant**（`rep1`、`rep2`）+ **Prometheus**（`:9090`，15 天保留，加载 [`deploy/prometheus/alerts.yaml`](../../deploy/prometheus/alerts.yaml) 中的 15 条告警规则）+ **Grafana**（`:3000`，自动配置 16 面板 [`deploy/grafana/relayx-dashboard.json`](../../deploy/grafana/relayx-dashboard.json)）：

```bash
docker compose -f deploy/docker-compose.prod.yml up -d --build
```

### 1.3 外部中间件全链路集成环境（`deploy/docker-compose.integration.yml`）

启动带健康检查的 **Redis 7**、**PostgreSQL 16**、**MySQL 8**、**RabbitMQ 3**、**NATS 2 (JetStream)**、**MinIO (S3)** 与 RelayX，用于端到端验证认证鉴权、数据桥接与企业网关：

```bash
docker compose -f deploy/docker-compose.integration.yml up -d --build
```

---

## 2. Kubernetes 生产级部署

### 2.1 Helm Chart（`deploy/helm/relayx/`）

内置 `statefulset-core.yaml`（3 Core OpenRaft Pod + 20 GiB PVC + 软反亲和性）、`deployment-replicant.yaml`、`hpa-replicant.yaml`（`autoscaling/v2`，2–20 副本 @ 70% CPU / 80% 内存）、`pdb.yaml`（Core `minAvailable: 2`，Replicant `minAvailable: 1`）、`networkpolicy.yaml`、`service-headless.yaml`（DNS A/SRV 发现）、`service-mqtt.yaml`（TCP 与 UDP LoadBalancer + ClusterIP 管理服务）、`servicemonitor.yaml` 以及非 Root 只读根文件系统安全上下文。

```bash
helm install relayx ./deploy/helm/relayx \
  --namespace mqtt --create-namespace \
  --set image.repository=ghcr.io/your-org/relayx \
  --set image.tag=0.2.0 \
  --set config.dashboard.adminPassword=strong-password \
  --set config.dashboard.jwtSecret=strong-jwt-secret
```

### 2.2 纯 Rust Kubernetes Operator（`deploy/operator/`）

`relayx-ctl operator` 内置原生 Kubernetes 控制器，调谐 `apps.relayx.io/v1alpha1` **`RelayXCluster`** 自定义资源（简称 `rx` / `rxc`），自动管理 Core StatefulSet、Replicant Deployment、Headless Service、ConfigMap、Raft 法定人数安全滚动升级与动态 OpenRaft §6 投票成员变更：

```bash
kubectl apply -f deploy/operator/crd-relayxcluster.yaml
kubectl apply -f deploy/operator/operator-rbac-deployment.yaml
```

`RelayXCluster` 清单示例：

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

## 3. 与 EMQX 完整性能压测报告

以下所有数据均直接取自仓库根目录提交的原始 JSON 压测报告（`bench_results_docker_rust-emqx.json`、`bench_results_docker_emqx.json`、`bench_results_cluster3_rust-emqx.json`、`bench_results_cluster3_emqx.json`、`bench_results_native.json`）。每个吞吐/延迟场景均执行 2 秒预热 + 8 秒采样，使用 `relayx-bench` 与 HDR 微秒直方图统计。

### 3.1 单节点 Docker 同规格对比（4 vCPU，2 GiB 内存）

复现命令：Linux 下执行 `./scripts/bench_docker.sh relayx` 与 `./scripts/bench_docker.sh emqx`（Windows 下执行 `pwsh scripts/bench_docker.ps1 -BrokerKind relayx|emqx`）。

| 测试场景 | RelayX | EMQX (`emqx/emqx:latest`) | 对比提升 |
|---|---:|---:|---:|
| 冷启动耗时 | **1,116 ms** | 9,030 ms | **快 8.1 倍** |
| 空载内存 | **0.86 MiB** | 396.4 MiB | **低 460 倍** |
| S2：2,000 并发建连（CPS / p50 / p99 / 内存） | **4,210/s** · 11.9 ms · 194.7 ms · **18.88 MiB** | 4,114/s · 13.6 ms · 209.8 ms · 399.9 MiB | **内存低 21.2 倍** |
| S3：QoS 0 1:1 峰值（50p/50s，64 B，v3.1.1） | **7,189,234 recv/s**（38.35 MiB） | 478,863 recv/s（397.5 MiB） | **15.0x** |
| S4：QoS 1 1:1 峰值（50p/50s，64 B，inflight 32） | **2,914,473 recv/s**（p50 5.1 ms，12.64 MiB） | 114,777 recv/s（p50 47.9 ms，448.7 MiB） | **25.4x** |
| S5：QoS 0 扇出（1p → 50s，64 B） | **11,312,519 recv/s**（28.84 MiB） | 978,900 recv/s（401.3 MiB） | **11.6x** |
| S6：通配符 `+/+` QoS 1（50p/50s，64 B） | **2,332,685 recv/s**（p50 2.7 ms，9.31 MiB） | 115,661 recv/s（p50 67.8 ms，450.6 MiB） | **20.2x** |
| S7：MQTT 5.0 共享订阅 QoS 1（20p/20s） | **2,012,137 recv/s**（p50 0.47 ms，13.22 MiB） | 112,409 recv/s（p50 8.42 ms，422.0 MiB） | **17.9x** |
| S8：受控端到端延迟（10k/s QoS 1，256 B，v5） | **p50 168 µs · p99 372 µs · p999 660 µs**（CPU 23.1%，12.7 MiB） | p50 271 µs · p99 652 µs · p999 1,116 µs（CPU 75.2%，387.5 MiB） | **p99 降 1.8 倍，CPU 省 3.3 倍** |

### 3.2 3 节点 Docker 集群对比（每节点 2 vCPU，1.5 GiB，总计 6 vCPU）

复现命令：Linux 下执行 `./scripts/bench_cluster_3node.sh relayx` 与 `./scripts/bench_cluster_3node.sh emqx`（Windows 下执行 `pwsh scripts/bench_cluster_3node.ps1 -ClusterKind relayx|emqx`）。
*拓扑说明*：RelayX 运行 **1 Core + 2 Replicants**；EMQX 开源版因 Replicant 仅限企业版，运行 **3 Core** 节点。在纯跨节点饱和测试（`c2`/`c3`）中，发布者向 `rep1` 不限速注入而订阅者位于 `rep2`，下表如实同时列出实际交付 `recv_rate` 与发布 `pub_rate`。

| 测试场景 | RelayX（3 节点） | EMQX（3 节点） | 对比提升 |
|---|---:|---:|---:|
| 集群启动就绪耗时 | **4.79 s** | 10.39 s | **快 2.2 倍** |
| 3 节点空载总内存 | **3.58 MiB** | 673.4 MiB | **低 188 倍** |
| C2：100% 跨节点 QoS 0（30p@rep1 → 30s@rep2） | **1,328,904 recv/s**（pub 2.63M/s，49.76 MiB） | 93,535 recv/s（pub 113k/s，964.8 MiB） | **交付 14.2x，内存低 19.4 倍** |
| C3：100% 跨节点 QoS 1（30p@rep1 → 30s@rep2） | **786,194 recv/s**（pub 1.70M/s，38.89 MiB） | 59,518 recv/s（pub 64k/s，811.9 MiB） | **交付 13.2x，内存低 20.9 倍** |
| C4：3 节点均衡网格 QoS 1（60p/60s，v5） | **3,010,164 recv/s**（p50 6.45 ms，34.55 MiB） | 125,867 recv/s（p50 13.10 ms，802.8 MiB） | **交付 23.9x，内存低 23.2 倍** |
| C5：100% 跨节点端到端延迟（6k/s QoS 1，256 B，v5） | **p50 249 µs · p99 547 µs**（CPU 24.5%，33.56 MiB） | p50 535 µs · p99 1,600 µs（CPU 104.6%，778.9 MiB） | **p99 降 2.9 倍，CPU 省 4.3 倍** |

### 3.3 原生单机基准（4 Workers，`scripts/bench_native.sh` / `scripts/bench_native.ps1`）

| 指标 / 场景 | 原生实测结果 |
|---|---|
| 冷启动耗时 / 空载 RSS | **675 ms** / **5.40 MiB** |
| 2,000 并发建连（CPS / p50 / RSS@2k） | **20,219 conn/s** · 9.50 ms · **24.97 MiB** |
| QoS 0 1:1 峰值（50p/50s，64 B） | **7,694,323 recv/s**（峰值 RSS 10.23 MiB） |
| QoS 0 扇出（1p → 50s，64 B） | **10,512,033 recv/s**（峰值 RSS 13.01 MiB） |
| QoS 1 1:1 峰值（50p/50s，64 B） | **1,716,106 recv/s**（峰值 RSS 18.33 MiB） |
| 受控端到端延迟（10k/s QoS 1，256 B，v5） | **p50 377 µs · p99 885 µs · p999 1,124 µs**（峰值 RSS 9.08 MiB） |

---

## 4. 使用 `relayx-bench` 执行压测与长稳泄漏检测

```bash
# 连接速率测试（2,000 客户端，并发 200）
relayx-bench -H 127.0.0.1:1883 -V 4 conn -c 2000 --concurrency 200 --hold-secs 5

# 跨节点 QoS 1 MQTT 5.0 收发吞吐压测
relayx-bench -H rep1:1883 --sub-host rep2:1883 -V 5 pubsub --mode pair -p 30 -s 30 -q 1 -S 64 --inflight 32 -d 10

# 长稳 Soak 测试（含周期断连重连扰动 + 线性回归 RSS 内存泄漏自动判定）
relayx-bench -H 127.0.0.1:1883 -V 5 soak \
  --soak-secs 600 --soak-conns 2000 --soak-pub-rate 5000 \
  --soak-churn-pct 10 --status-url http://127.0.0.1:18083/api/v5/status \
  --leak-threshold-pct 15.0 --csv-out soak-metrics.csv
```
