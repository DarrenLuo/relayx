export interface RuntimeConfigModel {
  // 1. MQTT protocol and session limits (Raft-replicated)
  max_packet_size: number;
  receive_maximum: number;
  max_inflight: number;
  max_mqueue_len: number;
  topic_alias_maximum: number;
  keepalive_multiplier: number;
  retry_interval_secs: number;
  handshake_timeout_secs: number;
  sys_interval_secs: number;
  graceful_shutdown_timeout_secs: number;
  channel_capacity: number;
  mqueue_store_qos0: boolean;
  // 2. Slow-consumer force shutdown (Raft-replicated)
  force_shutdown: {
    enable: boolean;
    max_mailbox_size: number;
    max_heap_size: number;
  };
  // 3. Dashboard security and slow subscriptions (Node-local hot settings)
  dashboard: {
    enforce_auth: boolean;
  };
  slow_subscriptions: {
    enabled: boolean;
    threshold_ms: number;
    top_k: number;
    expire_interval_secs: number;
    stats_type: 'whole' | 'internal' | 'response';
  };
  // 4. Network and listener options (Node-local)
  tcp_nodelay: boolean;
  proxy_protocol: boolean;
  tcp_backlog: number;
  ws_path: string;
  // Read-only node-local bind info
  listen_addr: string;
  tls_listen_addr: string;
  ws_listen_addr: string;
  stats_addr: string;
  data_dir: string;
  // 5. Raft cluster KV overrides
  cluster_config: Record<string, string>;
}

const num = (v: unknown, fallback: number): number => {
  const n = Number(v);
  return Number.isFinite(n) ? n : fallback;
};

const bool = (v: unknown, fallback: boolean): boolean =>
  typeof v === 'boolean' ? v : fallback;

const str = (v: unknown, fallback = ''): string =>
  typeof v === 'string' ? v : fallback;

const obj = (v: unknown): Record<string, unknown> =>
  v && typeof v === 'object' && !Array.isArray(v) ? (v as Record<string, unknown>) : {};

export function parseConfigModel(raw: Record<string, unknown>): RuntimeConfigModel {
  const fs = obj(raw.force_shutdown);
  const dash = obj(raw.dashboard);
  const ss = obj(raw.slow_subscriptions);
  const ccRaw = obj(raw.cluster_config);
  const cluster_config: Record<string, string> = {};
  for (const [k, v] of Object.entries(ccRaw)) {
    cluster_config[k] = typeof v === 'string' ? v : JSON.stringify(v);
  }
  const st = str(ss.stats_type, 'whole');
  const stats_type: 'whole' | 'internal' | 'response' =
    st === 'internal' || st === 'response' ? st : 'whole';

  return {
    max_packet_size: num(raw.max_packet_size, 1048576),
    receive_maximum: num(raw.receive_maximum, 32),
    max_inflight: num(raw.max_inflight, 32),
    max_mqueue_len: num(raw.max_mqueue_len, 1000),
    topic_alias_maximum: num(raw.topic_alias_maximum, 65535),
    keepalive_multiplier: num(raw.keepalive_multiplier, 1.5),
    retry_interval_secs: num(raw.retry_interval_secs, 30),
    handshake_timeout_secs: num(raw.handshake_timeout_secs, 15),
    sys_interval_secs: num(raw.sys_interval_secs, 60),
    graceful_shutdown_timeout_secs: num(raw.graceful_shutdown_timeout_secs, 10),
    channel_capacity: num(raw.channel_capacity, 1024),
    mqueue_store_qos0: bool(raw.mqueue_store_qos0, true),
    force_shutdown: {
      enable: bool(fs.enable, true),
      max_mailbox_size: num(fs.max_mailbox_size, 4096),
      max_heap_size: num(fs.max_heap_size, 33554432),
    },
    dashboard: {
      enforce_auth: bool(dash.enforce_auth, false),
    },
    slow_subscriptions: {
      enabled: bool(ss.enabled, false),
      threshold_ms: num(ss.threshold_ms, 500),
      top_k: num(ss.top_k, 1000),
      expire_interval_secs: num(ss.expire_interval_secs, 300),
      stats_type,
    },
    tcp_nodelay: bool(raw.tcp_nodelay, true),
    proxy_protocol: bool(raw.proxy_protocol, false),
    tcp_backlog: num(raw.tcp_backlog, 1024),
    ws_path: str(raw.ws_path, '/mqtt'),
    listen_addr: str(raw.listen_addr, '-'),
    tls_listen_addr: str(raw.tls_listen_addr, 'Disabled'),
    ws_listen_addr: str(raw.ws_listen_addr, 'Disabled'),
    stats_addr: str(raw.stats_addr, '-'),
    data_dir: str(raw.data_dir, 'Memory only'),
    cluster_config,
  };
}

const SCALAR_KEYS = [
  'max_packet_size',
  'receive_maximum',
  'max_inflight',
  'max_mqueue_len',
  'topic_alias_maximum',
  'keepalive_multiplier',
  'retry_interval_secs',
  'handshake_timeout_secs',
  'sys_interval_secs',
  'graceful_shutdown_timeout_secs',
  'channel_capacity',
  'mqueue_store_qos0',
  'tcp_nodelay',
  'proxy_protocol',
  'tcp_backlog',
  'ws_path',
] as const;

export function buildConfigPatch(
  base: RuntimeConfigModel,
  draft: RuntimeConfigModel,
): { patch: Record<string, unknown>; changeCount: number } {
  const patch: Record<string, unknown> = {};
  let changeCount = 0;

  for (const key of SCALAR_KEYS) {
    if (draft[key] !== base[key]) {
      patch[key] = draft[key];
      changeCount += 1;
    }
  }

  let fsChanges = 0;
  for (const k of ['enable', 'max_mailbox_size', 'max_heap_size'] as const) {
    if (draft.force_shutdown[k] !== base.force_shutdown[k]) fsChanges += 1;
  }
  if (fsChanges > 0) {
    patch.force_shutdown = { ...draft.force_shutdown };
    changeCount += fsChanges;
  }

  if (draft.dashboard.enforce_auth !== base.dashboard.enforce_auth) {
    patch.dashboard = { enforce_auth: draft.dashboard.enforce_auth };
    changeCount += 1;
  }

  let ssChanges = 0;
  for (const k of ['enabled', 'threshold_ms', 'top_k', 'expire_interval_secs', 'stats_type'] as const) {
    if (draft.slow_subscriptions[k] !== base.slow_subscriptions[k]) ssChanges += 1;
  }
  if (ssChanges > 0) {
    patch.slow_subscriptions = { ...draft.slow_subscriptions };
    changeCount += ssChanges;
  }

  const kvPatch: Record<string, string> = {};
  for (const [k, v] of Object.entries(draft.cluster_config)) {
    if (base.cluster_config[k] !== v) {
      kvPatch[k] = v;
      changeCount += 1;
    }
  }
  if (Object.keys(kvPatch).length > 0) {
    patch.cluster_config = kvPatch;
  }

  return { patch, changeCount };
}
