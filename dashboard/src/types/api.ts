export * from './enterprise';
export * from './phase7';
export * from './phase8';
export * from './phase9';

export interface PaginationMeta {
  page: number;
  limit: number;
  count: number;
  hasnext: boolean;
}

export interface Paginated<T> {
  data: T[];
  meta?: PaginationMeta;
}

export interface NodeStatus {
  node: string;
  role: string;
  version: string;
  status: string;
  uptime_secs: number;
  cluster_peers?: number;
  auth_enforced?: boolean;
  sso_enabled?: boolean;
  saml_enabled?: boolean;
  ldap_sso_enabled?: boolean;
  protocol_version?: number;
  ready?: boolean;
}

export interface ReadyProbe {
  status: string;
  reason?: string;
  node?: string;
  overloaded?: boolean;
  draining?: boolean;
  evicting?: boolean;
}

export type BrokerStats = Record<string, number>;
export type BrokerMetrics = Record<string, number>;

export interface MonitorCurrent {
  node: string;
  connections: number;
  sessions: number;
  subscriptions: number;
  topics: number;
  retained: number;
  delayed: number;
  received_msg_rate: number;
  sent_msg_rate: number;
  dropped_msg_rate: number;
  bytes_received_rate: number;
  bytes_sent_rate: number;
  overloaded: boolean;
  alarms_active: number;
}

export interface ClusterNodeInfo {
  node: string;
  role: string;
  mqtt_addr?: string;
  cluster_addr?: string;
  connections?: number;
  subscriptions?: number;
  uptime?: number;
}

export interface RaftState {
  role: string;
  leader_id?: string | null;
  term?: number;
  current_term?: number;
  commit_index?: number;
  voters?: string[];
}

export interface ClusterTransportStats {
  qos0_enqueued?: number;
  qos12_enqueued?: number;
  qos0_dropped?: number;
  qos12_overflow_dropped?: number;
}

export interface ClusterOverview {
  name: string;
  self?: string;
  role: string;
  connected_peers?: number;
  core_nodes?: string[];
  replicant_nodes?: string[];
  discovery_strategy?: string;
  tls_enabled?: boolean;
  raft?: RaftState | null;
  eviction?: { evicting?: boolean } | null;
  transport?: ClusterTransportStats;
  protocol_version?: number;
  capabilities?: import('./phase8').ClusterCapabilitiesView;
  nodes?: ClusterNodeInfo[];
}

export interface ClusterRaftInfo {
  cluster_name?: string;
  node: string;
  role: string;
  is_leader: boolean;
  core_nodes?: string[];
  replicant_nodes?: string[];
  discovery_strategy?: string;
  tls_enabled?: boolean;
  raft?: RaftState | null;
  transport?: ClusterTransportStats;
  eviction?: { evicting?: boolean } | null;
  protocol_version?: number;
  capabilities?: import('./phase8').ClusterCapabilitiesView;
}

export interface ClientInfo {
  clientid: string;
  username?: string | null;
  ip_address?: string;
  proto_ver?: number;
  transport?: string;
  keepalive?: number;
  clean_start?: boolean;
  connected?: boolean;
  node?: string;
}

export interface SubscriptionInfo {
  clientid: string;
  topic: string;
  qos: number;
  node?: string;
}

export interface RouteInfo {
  topic: string;
  node: string;
}

export interface RetainedMessage {
  topic: string;
  qos: number;
  payload: string;
}

export interface DelayedMessage {
  id: string;
  msgid?: number;
  topic: string;
  qos: number;
  payload: string;
  delay_interval?: number;
  delayed_remaining?: number;
}

export interface RuleMetrics {
  matched?: number;
  passed?: number;
  actions_success?: number;
  actions_failed?: number;
}

export interface RuleInfo {
  id: string;
  name: string;
  sql: string;
  actions?: unknown[];
  enable: boolean;
  description?: string;
  metrics?: RuleMetrics;
}

export interface RuleTestResult {
  matched: boolean;
  result: unknown[];
}

export interface BridgeMetrics {
  matched?: number;
  sent?: number;
  success?: number;
  failed?: number;
  dropped?: number;
  buffered?: number;
}

export interface BridgeInfo {
  id: string;
  name: string;
  type: string;
  enable: boolean;
  status: string;
  circuit_state?: string;
  metrics?: BridgeMetrics;
}

export interface SchemaInfo {
  name: string;
  type: string;
  source?: string;
  description?: string;
}

export interface GatewayInfo {
  name: string;
  protocol: string;
  status: string;
  enable: boolean;
  listen_addr: string;
  current_connections?: number;
  messages_in?: number;
  messages_out?: number;
}

export interface GatewayClientInfo {
  clientid?: string;
  id?: string;
  peername?: string;
  ip_address?: string;
  protocol?: string;
  connected?: boolean;
}

export interface ExHookServer {
  name: string;
  url: string;
  protocol: string;
  priority: number;
  enable: boolean;
  status: string;
  metrics?: { succeed?: number; failed?: number };
}
