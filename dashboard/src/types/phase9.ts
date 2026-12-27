export interface JsonSchemaProperty {
  type?: 'string' | 'integer' | 'number' | 'boolean' | 'array' | 'object' | string;
  title?: string;
  description?: string;
  default?: unknown;
  enum?: Array<string | number>;
  format?: string;
  minimum?: number;
  maximum?: number;
  placeholder?: string;
}

export interface JsonSchemaObject {
  type?: string;
  title?: string;
  description?: string;
  required?: string[];
  properties?: Record<string, JsonSchemaProperty>;
}

export type PluginCapability = 'sink' | 'source' | 'authn' | 'authz' | string;

export interface ConnectorPluginInfo {
  plugin_id: string;
  display_name: string;
  version: string;
  description?: string;
  endpoint: string;
  capabilities: PluginCapability[];
  config_schema_json?: JsonSchemaObject | null;
  healthy: boolean;
  registered_at_ms?: number;
  last_error?: string | null;
}

export interface AuditExportStatusView {
  enabled: boolean;
  syslog_udp_addr?: string | null;
  syslog_tcp_addr?: string | null;
  syslog_facility?: number;
  syslog_app_name?: string;
  webhook_url?: string | null;
  has_webhook_auth_header?: boolean;
  batch_size?: number;
  flush_interval_ms?: number;
  exported_syslog?: number;
  exported_webhook?: number;
  export_errors?: number;
  dropped_queue_full?: number;
  last_error?: string | null;
}

export interface AuditExportTestResult {
  ok?: boolean;
  passed?: boolean;
  syslog_ok?: boolean | null;
  webhook_ok?: boolean | null;
  message?: string | null;
  error?: string | null;
  [key: string]: unknown;
}
