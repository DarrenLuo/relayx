export interface ClusterLinkInfo {
  name: string;
  remote_addr: string;
  topics?: string[];
  client_id?: string;
  connected: boolean;
  sent?: number;
  received?: number;
  dropped?: number;
  buffered?: number;
  loop_prevented?: number;
  metrics?: { buffered?: number; loop_prevented?: number };
}

export interface RebalanceStatus {
  phase?: string;
  [key: string]: unknown;
}

export interface NamespaceInfo {
  name: string;
  enabled: boolean;
  mountpoint_prefix?: string;
  active_sessions?: number;
  max_sessions?: number;
  messages_in?: number;
  messages_out?: number;
  rate_limited?: number;
}

export interface PluginInfo {
  name: string;
  version: string;
  description?: string;
  hooks?: string[];
  status: string;
  metrics?: {
    executions?: number;
    errors?: number;
    total_fuel_consumed?: number;
    avg_exec_us?: number;
    pooling_enabled?: boolean;
  };
}

export interface OtelStatus {
  enabled: boolean;
  endpoint?: string;
  service_name?: string;
  sample_ratio?: number;
  spans_exported?: number;
  spans_dropped?: number;
  export_errors?: number;
  export_failures?: number;
  metrics_enabled?: boolean;
  metrics_endpoint?: string;
  metrics_interval_ms?: number;
  metrics_exported?: number;
  metrics_export_errors?: number;
}

export interface FileTransferStats {
  active_transfers?: number;
  active_uploads?: number;
  completed_files?: number;
  bytes_received?: number;
  total_bytes?: number;
  [key: string]: unknown;
}

export interface SsoConfigView {
  enabled: boolean;
  issuer?: string;
  client_id?: string;
  authorization_endpoint?: string | null;
  token_endpoint?: string | null;
  has_client_secret?: boolean;
  scopes?: string;
  allowed_audiences?: string[];
  state_ttl_secs?: number;
  max_pending_states?: number;
  jwks_endpoint?: string | null;
  redirect_uri?: string;
  role_claim?: string;
  default_role?: string;
  [key: string]: unknown;
}

export interface SamlSsoConfigView {
  enabled: boolean;
  entity_id?: string;
  idp_sso_url?: string;
  acs_url?: string;
  has_idp_cert?: boolean;
  idp_cert_subject?: string | null;
  role_attribute?: string;
  default_role?: string;
  role_mapping?: Record<string, string>;
  want_assertions_signed?: boolean;
  clock_skew_secs?: number;
  state_ttl_secs?: number;
  max_pending_states?: number;
  pending_states?: number;
}

export interface LdapSsoConfigView {
  enabled: boolean;
  server?: string;
  use_tls?: boolean;
  use_starttls?: boolean;
  bind_dn?: string | null;
  has_bind_password?: boolean;
  base_dn?: string;
  user_dn_template?: string | null;
  filter?: string;
  group_attribute?: string;
  role_mapping?: Record<string, string>;
  default_role?: string;
  timeout_ms?: number;
}

export interface AuthUser {
  user_id: string;
  is_superuser: boolean;
}

export interface AclRule {
  id: string;
  permission: string;
  action: string;
  topic: string;
}

export interface BannedEntry {
  as_type: string;
  who: string;
  reason?: string;
}

export interface ApiKeyInfo {
  name: string;
  app_id?: string;
  api_key?: string;
  secret_key?: string;
  api_secret?: string;
  role?: string;
  enable: boolean;
  desc?: string;
}

export interface DashboardUser {
  username: string;
  role: string;
  description?: string;
}

export interface AlarmInfo {
  name: string;
  node: string;
  activated: boolean;
  message: string;
}

export interface SlowSubInfo {
  clientid: string;
  topic: string;
  timespan_ms?: number;
  max_timespan_ms?: number;
  node: string;
}

export interface TopicMetricInfo {
  topic: string;
  'messages.in.count'?: number;
  'messages.out.count'?: number;
  'messages.dropped.count'?: number;
  messages_in_count?: number;
  messages_out_count?: number;
  messages_dropped_count?: number;
}

export interface AutoSubRule {
  topic: string;
  qos: number;
}

export interface TopicRewriteRule {
  action: string;
  source_topic: string;
  re: string;
  dest_topic: string;
}

export interface AuditEntry {
  id: number;
  timestamp_ms: number;
  action: string;
  target: string;
  result: string;
  actor: string;
}

export interface TraceInfo {
  name: string;
  type: string;
  filter: string;
  status: string;
  expires_at_ms: number | null;
  event_count?: number;
}

export interface ListenerInfo {
  id: string;
  type: string;
  kind?: string;
  bind: string;
  bind_addr?: string;
  running: boolean;
  enabled?: boolean;
  current_connections?: number;
  max_connections?: number;
  max_conn_rate?: number;
  ws_path?: string;
  proxy_protocol?: boolean;
  node: string;
}

export interface BackupBundle {
  node?: string;
  users?: unknown[];
  acl_rules?: unknown[];
  rules?: unknown[];
  retained?: unknown[];
  [key: string]: unknown;
}
