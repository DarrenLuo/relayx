import { useState } from 'react';
import { api } from '../../lib/api';
import { encPath } from '../../lib/format';
import { useI18n } from '../../lib/i18n';
import type { ConnectorInfo, ConnectorPluginInfo } from '../../types/api';
import { useConfirm } from '../../components/ConfirmDialog';
import { Drawer } from '../../components/Drawer';
import { EmptyState } from '../../components/EmptyState';
import { extractSchemaDefaults, JsonSchemaForm } from '../../components/JsonSchemaForm';
import { useToast } from '../../components/Toast';
import { Field, Panel, StatusTag, ToggleSwitch } from '../../components/UiPrimitives';

type GroupKey = 'grpCore' | 'grpDb' | 'grpCloud';

const CONNECTOR_GROUPS: ReadonlyArray<{ groupKey: GroupKey; kinds: ReadonlyArray<{ value: string; label: string }> }> = [
  {
    groupKey: 'grpCore',
    kinds: [
      { value: 'webhook', label: 'webhook (HTTP Webhook)' },
      { value: 'mqtt', label: 'mqtt (MQTT Bridge)' },
      { value: 'kafka', label: 'kafka (Apache Kafka)' },
      { value: 'rabbitmq', label: 'rabbitmq (RabbitMQ)' },
      { value: 'nats', label: 'nats (NATS / JetStream)' },
      { value: 'pulsar', label: 'pulsar (Apache Pulsar)' },
      { value: 'rocketmq', label: 'rocketmq (Apache RocketMQ 5.x)' },
    ],
  },
  {
    groupKey: 'grpDb',
    kinds: [
      { value: 'postgres', label: 'postgres (PostgreSQL / TimescaleDB)' },
      { value: 'mysql', label: 'mysql (MySQL / MariaDB)' },
      { value: 'redis', label: 'redis (Redis / Valkey)' },
      { value: 'mongodb', label: 'mongodb (MongoDB)' },
      { value: 'clickhouse', label: 'clickhouse (ClickHouse)' },
      { value: 'influxdb', label: 'influxdb (InfluxDB)' },
      { value: 'tdengine', label: 'tdengine (TDengine)' },
      { value: 'elasticsearch', label: 'elasticsearch (Elasticsearch / OpenSearch)' },
      { value: 'doris', label: 'doris (Apache Doris)' },
      { value: 'greptimedb', label: 'greptimedb (GreptimeDB)' },
      { value: 'iotdb', label: 'iotdb (Apache IoTDB)' },
    ],
  },
  {
    groupKey: 'grpCloud',
    kinds: [
      { value: 's3', label: 's3 (AWS S3 / MinIO)' },
      { value: 'kinesis', label: 'kinesis (AWS Kinesis)' },
      { value: 'dynamodb', label: 'dynamodb (AWS DynamoDB)' },
      { value: 'gcp_pubsub', label: 'gcp_pubsub (GCP Pub/Sub)' },
      { value: 'azure_event_hubs', label: 'azure_event_hubs (Azure Event Hubs)' },
    ],
  },
];

interface ConnectorsPanelProps {
  connectors: ConnectorInfo[];
  connectorPlugins?: ConnectorPluginInfo[];
  onChanged: () => void;
}

export function ConnectorsPanel({ connectors, connectorPlugins = [], onChanged }: ConnectorsPanelProps) {
  const { t } = useI18n();
  const confirm = useConfirm();
  const notify = useToast();

  const [open, setOpen] = useState(false);
  const [name, setName] = useState('');
  const [kind, setKind] = useState('webhook');
  const [desc, setDesc] = useState('');
  const [enabled, setEnabled] = useState(true);
  const [cfgJson, setCfgJson] = useState('{"url": "http://127.0.0.1:9000/ingest"}');
  const [oauthJson, setOauthJson] = useState('');
  const [pluginId, setPluginId] = useState('');
  const [pluginCfg, setPluginCfg] = useState<Record<string, unknown>>({});
  const [probing, setProbing] = useState<string | null>(null);

  const selectedPlugin = connectorPlugins.find((p) => p.plugin_id === pluginId) || null;

  const selectPluginById = (nextId: string) => {
    setPluginId(nextId);
    const found = connectorPlugins.find((p) => p.plugin_id === nextId);
    setPluginCfg(extractSchemaDefaults(found?.config_schema_json));
  };

  const handleKindChange = (nextKind: string) => {
    setKind(nextKind);
    if (nextKind === 'grpc_plugin' && !pluginId && connectorPlugins.length > 0) {
      selectPluginById(connectorPlugins[0].plugin_id);
    }
  };

  const createConnector = async () => {
    try {
      let config: Record<string, unknown>;
      if (kind === 'grpc_plugin') {
        if (!pluginId) return notify(t.grpcPlugins.pluginRequired, 'error');
        config = { plugin_id: pluginId, config: pluginCfg };
      } else {
        config = cfgJson.trim() ? (JSON.parse(cfgJson) as Record<string, unknown>) : {};
      }
      const oauth2 = oauthJson.trim() ? (JSON.parse(oauthJson) as Record<string, unknown>) : null;
      await api('/api/v5/connectors', {
        method: 'POST',
        body: JSON.stringify({ name: name.trim(), kind, enabled, description: desc.trim(), config, oauth2 }),
      });
      setName('');
      setDesc('');
      setOpen(false);
      notify(t.bridges.connCreated);
      onChanged();
    } catch (err) {
      notify(err instanceof Error ? err.message : t.bridges.connCreateFailed, 'error');
    }
  };

  const statusText = (raw: string | undefined) => {
    const st = (raw || '').toLowerCase();
    if (st === 'connected') return t.common.connected;
    if (st === 'disconnected') return t.common.disconnected;
    if (st === 'stopped') return t.common.stopped;
    if (st === 'running') return t.common.running;
    return raw || t.bridges.unknown;
  };

  const probeConnector = async (connName: string) => {
    setProbing(connName);
    try {
      const res = await api<{ status?: string; ok?: boolean; message?: string }>(
        `/api/v5/connectors/${encPath(connName)}/probe`,
        { method: 'POST', body: '{}' },
      );
      const healthy = res.ok !== false && res.status !== 'disconnected';
      const st = res.status ? statusText(res.status) : healthy ? t.common.connected : t.bridges.probeFailed;
      const base = t.bridges.probeToast.replace('{name}', connName).replace('{status}', st);
      notify(`${base}${res.message ? ` (${res.message})` : ''}`, healthy ? 'info' : 'error');
      onChanged();
    } catch (err) {
      notify(err instanceof Error ? err.message : t.bridges.probeFailed, 'error');
    } finally {
      setProbing(null);
    }
  };

  const deleteConnector = async (connName: string) => {
    const ok = await confirm({
      title: t.bridges.delConnTitle,
      message: t.bridges.delConnMsg.replace('{name}', connName),
      confirmLabel: t.common.delete,
      danger: true,
    });
    if (!ok) return;
    try {
      await api(`/api/v5/connectors/${encPath(connName)}`, { method: 'DELETE' });
      notify(t.bridges.connDeleted.replace('{name}', connName));
      onChanged();
    } catch (err) {
      notify(err instanceof Error ? err.message : t.bridges.deleteFailed, 'error');
    }
  };

  return (
    <>
      <Panel
        title={t.bridges.connsTitle}
        subtitle={t.bridges.connsSub}
        actions={
          <button type="button" className="btn btn-primary" onClick={() => setOpen(true)}>
            {t.bridges.newConnector}
          </button>
        }
      >
        {connectors.length ? (
          <div className="overflow-x-auto">
            <table className="data-table">
              <thead>
                <tr>
                  <th scope="col">{t.common.name}</th>
                  <th scope="col">{t.common.type}</th>
                  <th scope="col">{t.common.status}</th>
                  <th scope="col">OAuth 2.0</th>
                  <th scope="col">{t.common.description}</th>
                  <th scope="col">{t.common.actions}</th>
                </tr>
              </thead>
              <tbody>
                {connectors.map((c) => {
                  const st = (c.status || '').toLowerCase();
                  const tone = st === 'connected' ? 'ok' : st === 'stopped' ? 'neutral' : 'warn';
                  return (
                    <tr key={c.name}>
                      <td className="font-mono font-semibold">{c.name}</td>
                      <td className="font-mono">{c.kind || c.type}</td>
                      <td>
                        <StatusTag label={statusText(c.status)} tone={tone} />
                      </td>
                      <td>{c.oauth2 ? t.bridges.configured : '-'}</td>
                      <td>{c.description || '-'}</td>
                      <td>
                        <div className="inline-flex gap-1.5">
                          <button
                            type="button"
                            disabled={probing === c.name}
                            className="btn"
                            onClick={() => probeConnector(c.name)}
                          >
                            {probing === c.name ? t.bridges.probing : t.bridges.probe}
                          </button>
                          <button type="button" className="btn btn-danger" onClick={() => deleteConnector(c.name)}>
                            {t.common.delete}
                          </button>
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        ) : (
          <EmptyState title={t.bridges.noConns} description={t.bridges.noConnsDesc} />
        )}
      </Panel>

      <Drawer open={open} title={t.bridges.newConnector} subtitle="POST /api/v5/connectors" onClose={() => setOpen(false)}>
        <div className="flex flex-col gap-3.5">
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <Field label={t.bridges.connName}>
              <input className="font-mono" value={name} onChange={(e) => setName(e.target.value)} placeholder="kafka-prod" />
            </Field>
            <Field label={t.bridges.connKind}>
              <select value={kind} onChange={(e) => handleKindChange(e.target.value)}>
                {CONNECTOR_GROUPS.map((group) => (
                  <optgroup key={group.groupKey} label={t.bridges[group.groupKey]}>
                    {group.kinds.map((k) => (
                      <option key={k.value} value={k.value}>{k.label}</option>
                    ))}
                  </optgroup>
                ))}
                <optgroup label={t.grpcPlugins.tabLabel}>
                  <option value="grpc_plugin">{t.grpcPlugins.kindLabel}</option>
                </optgroup>
              </select>
            </Field>
          </div>
          <Field label={t.common.description}>
            <input value={desc} onChange={(e) => setDesc(e.target.value)} placeholder={t.bridges.connDescPlaceholder} />
          </Field>
          {kind === 'grpc_plugin' ? (
            <div className="flex flex-col gap-3 p-3 rounded-md bg-subtle border border-line">
              <Field label={t.grpcPlugins.selectPlugin}>
                <select value={pluginId} onChange={(e) => selectPluginById(e.target.value)}>
                  <option value="">{t.grpcPlugins.selectPluginPrompt}</option>
                  {connectorPlugins.map((p) => (
                    <option key={p.plugin_id} value={p.plugin_id}>
                      {p.plugin_id} ({p.display_name} v{p.version})
                    </option>
                  ))}
                </select>
              </Field>
              {!connectorPlugins.length ? (
                <p className="t-sm text-ink-2">{t.grpcPlugins.noRegisteredHint}</p>
              ) : selectedPlugin ? (
                <div className="pt-2 border-t border-line">
                  <div className="t-sm font-semibold text-ink-1 mb-2">{t.grpcPlugins.pluginConfigTitle}</div>
                  <JsonSchemaForm
                    schema={selectedPlugin.config_schema_json}
                    value={pluginCfg}
                    onChange={setPluginCfg}
                  />
                </div>
              ) : null}
            </div>
          ) : (
            <Field label={t.bridges.connConfig}>
              <textarea rows={4} value={cfgJson} onChange={(e) => setCfgJson(e.target.value)} />
            </Field>
          )}
          <Field label={t.bridges.connOauth}>
            <textarea
              rows={3}
              value={oauthJson}
              onChange={(e) => setOauthJson(e.target.value)}
              placeholder='{"token_url":"https://idp/oauth/token","client_id":"cid","client_secret":"sec"}'
            />
          </Field>
          <ToggleSwitch label={t.common.enabled} checked={enabled} onChange={setEnabled} />
          <div className="pt-2 border-t border-line">
            <button type="button" className="btn btn-primary" onClick={createConnector}>
              {t.common.create}
            </button>
          </div>
        </div>
      </Drawer>
    </>
  );
}
