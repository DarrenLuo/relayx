export interface PeerNegotiationView {
  node_id: string;
  negotiated_version: number;
  remote_protocol_min?: number;
  remote_protocol_max?: number;
  capability_names?: string[];
}

export interface ClusterCapabilitiesView {
  local_protocol_min?: number;
  local_protocol_max?: number;
  local_capability_names?: string[];
  active_protocol_version?: number;
  active_capability_names?: string[];
  mixed_version_rolling_upgrade?: boolean;
  peers?: PeerNegotiationView[];
}

export interface MetricsHistoryPoint {
  ts?: number;
  timestamp_ms?: number;
  timestamp?: number;
  in_rate?: number;
  received_msg_rate?: number;
  out_rate?: number;
  sent_msg_rate?: number;
  connections?: number;
  conns?: number;
}

export interface MetricsHistoryResponse {
  window?: string;
  points?: MetricsHistoryPoint[];
  samples?: MetricsHistoryPoint[];
  data?: MetricsHistoryPoint[];
}

export type ValidationStrategy = 'all_pass' | 'any_pass';
export type ValidationFailureAction = 'drop' | 'disconnect' | 'ignore';

export interface ValidationCheckItem {
  type?: 'schema' | 'sql' | 'inline_json_schema';
  schema_name?: string;
  schema?: string | boolean | Record<string, unknown>;
  message_type?: string | null;
  expression?: string;
  sql?: string;
  kind?: { schema?: string; sql?: string } | Record<string, string>;
}

export interface ValidationMetricsView {
  matched?: number;
  succeeded?: number;
  failed?: number;
}

export interface SchemaValidationRule {
  name: string;
  description?: string;
  enable: boolean;
  topics: string[];
  strategy: ValidationStrategy;
  checks: ValidationCheckItem[];
  failure_action: ValidationFailureAction;
  log_failure?: boolean;
  metrics?: ValidationMetricsView;
}

export interface ValidationTestResult {
  passed?: boolean;
  outcome?: string | Record<string, unknown>;
  rule?: string;
  action?: string;
  reason?: string;
  errors?: Array<{ path?: string; message?: string } | string>;
  [key: string]: unknown;
}

export type TransformOpType =
  | 'decode_json'
  | 'decode_protobuf'
  | 'decode_avro'
  | 'set_field'
  | 'copy_field'
  | 'rename_field'
  | 'drop_field'
  | 'set_topic'
  | 'set_qos'
  | 'set_retain'
  | 'set_user_prop'
  | 'encode_json';

export interface TransformOpSpec {
  op: string;
  /** Unparsed set_field input while editing. Excluded from the serialized operation. */
  valueDraft?: string;
  schema?: string;
  path?: string;
  value?: unknown;
  from?: string;
  to?: string;
  template?: string;
  qos?: number;
  retain?: boolean;
  key?: string;
  value_template?: string;
}

export interface MessageTransformRule {
  name: string;
  description?: string;
  enable: boolean;
  topics: string[];
  failure_action: ValidationFailureAction;
  operations: Array<TransformOpSpec | Record<string, unknown>>;
  metrics?: ValidationMetricsView;
}

export interface TransformTestResult {
  outcome?: string;
  transformed?: boolean;
  message?: {
    topic?: string;
    payload?: string;
    qos?: number;
    retain?: boolean;
    user_props?: Record<string, string>;
  };
  reason?: string;
  [key: string]: unknown;
}

export interface PskEntryView {
  id: string;
  secret_len: number;
  enabled: boolean;
  description?: string | null;
  updated_at_ms: number;
}

export interface PskStoreMetrics {
  entries?: number;
  lookups_total?: number;
  hits_total?: number;
  misses_total?: number;
  reloads_total?: number;
}

export interface AgentSkill {
  id: string;
  name: string;
  description?: string;
  tags?: string[];
  input_modes?: string[];
  output_modes?: string[];
}

export interface AgentCard {
  agent_id: string;
  namespace: string;
  name: string;
  version: string;
  description?: string;
  capabilities: string[];
  skills: AgentSkill[];
  mqtt_inbox_topic: string;
  endpoint?: string | null;
  metadata?: Record<string, string>;
  ttl_secs: number;
  last_heartbeat_ms: number;
}

export interface A2aRegistryMetrics {
  registered_agents?: number;
  registrations_total?: number;
  heartbeats_total?: number;
  unregistrations_total?: number;
  expired_total?: number;
  discoveries_total?: number;
}

export interface ExtSubSpec {
  name: string;
  source_type: 'mqtt' | 'kafka' | 'rabbitmq' | 'nats';
  remote_endpoint: string;
  remote_topic: string;
  local_topic_prefix: string;
  qos: number;
  enabled: boolean;
  config?: Record<string, unknown>;
}

export interface ExtSubMetricsSnapshot {
  messages_forwarded: number;
  messages_deduplicated: number;
  errors: number;
  bytes_forwarded: number;
  last_message_at_ms?: number | null;
  started_at_ms?: number | null;
}

export interface ExtSubView {
  spec: ExtSubSpec;
  status: 'stopped' | 'running' | 'error';
  last_error?: string | null;
  metrics: ExtSubMetricsSnapshot;
}

export interface ExtSubManagerMetrics {
  total?: number;
  running?: number;
  stopped?: number;
  error?: number;
  messages_forwarded?: number;
  messages_deduplicated?: number;
  errors?: number;
}

export type KmsBackendKind = 'local' | 'vault' | 'aws_kms';

export interface KmsVaultStatus {
  provider?: KmsBackendKind | string;
  backend?: KmsBackendKind | string;
  enabled?: boolean;
  active_key_id?: string | null;
  key_id?: string | null;
  key_ids?: string[];
  vault_addr?: string | null;
  vault_mount?: string | null;
  vault_key_name?: string | null;
  vault_namespace?: string | null;
  has_vault_token?: boolean;
  aws_region?: string | null;
  aws_key_id?: string | null;
  aws_endpoint?: string | null;
  has_aws_credentials?: boolean;
  cache_ttl_secs?: number;
  [key: string]: unknown;
}

export interface KmsSelfTestResult {
  ok?: boolean;
  passed?: boolean;
  provider?: string;
  ciphertext?: string;
  roundtrip_ms?: number;
  latency_ms?: number;
  error?: string;
  [key: string]: unknown;
}
