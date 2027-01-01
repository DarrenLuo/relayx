export interface DynamicListenerSpec {
  id: string;
  kind: 'tcp' | 'tls' | 'ws' | 'wss' | 'quic';
  bind_addr: string;
  enabled: boolean;
  max_connections: number;
  max_conn_rate: number;
  ws_path?: string;
  proxy_protocol?: boolean;
  tls_cert_path?: string;
  tls_key_path?: string;
  tls_ca_cert_path?: string;
}

export interface ChainSourceMetrics {
  matched?: number;
  allow?: number;
  deny?: number;
  nomatch?: number;
  failed?: number;
}

export interface ChainSourceInfo {
  id: string;
  mechanism?: string;
  backend?: string;
  type?: string;
  enabled: boolean;
  config?: Record<string, unknown>;
  metrics?: ChainSourceMetrics;
}

export interface CsvImportReport {
  total_rows: number;
  imported: number;
  skipped: number;
  failed: number;
  errors: { line: number; reason: string }[];
}

export interface ConnectorInfo {
  name: string;
  kind: string;
  type?: string;
  enabled: boolean;
  status: string;
  description?: string;
  config?: Record<string, unknown>;
  oauth2?: Record<string, unknown> | null;
}

export interface ActionInfo {
  name: string;
  connector: string;
  enabled: boolean;
  description?: string;
  parameters?: Record<string, unknown>;
  metrics?: { matched?: number; success?: number; failed?: number };
}

export interface SourceInfo {
  name: string;
  connector: string;
  enabled: boolean;
  description?: string;
  parameters?: Record<string, unknown>;
  metrics?: { received?: number; failed?: number };
}

export interface QueueMetrics {
  enqueued?: number;
  delivered?: number;
  acked?: number;
  nacked?: number;
  dlq_count?: number;
  depth?: number;
  inflight?: number;
}

export interface QueueInfo {
  name: string;
  topic_filter: string;
  dispatch_strategy: 'round_robin' | 'least_inflight' | string;
  max_len: number;
  ttl_secs: number;
  max_retries: number;
  dlq_topic?: string | null;
  metrics?: QueueMetrics;
}

export interface StreamMetrics {
  appended?: number;
  total_bytes?: number;
  record_count?: number;
  earliest_offset?: number;
  latest_offset?: number;
}

export interface StreamInfo {
  name: string;
  topic_filter: string;
  retention_secs: number;
  max_bytes: number;
  max_records: number;
  metrics?: StreamMetrics;
}

export interface StreamRecord {
  offset: number;
  timestamp_ms: number;
  topic: string;
  payload: string;
  qos: number;
}
