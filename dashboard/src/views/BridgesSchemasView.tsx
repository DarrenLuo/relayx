import { useCallback, useState } from 'react';
import { api, usePoll } from '../lib/api';
import { encPath, fmtNum } from '../lib/format';
import { useI18n } from '../lib/i18n';
import type {
  ActionInfo, BridgeInfo, ConnectorInfo, ConnectorPluginInfo, Paginated, SchemaInfo, SourceInfo,
} from '../types/api';
import { useConfirm } from '../components/ConfirmDialog';
import { EmptyState } from '../components/EmptyState';
import { SegmentedControl } from '../components/SegmentedControl';
import { useToast } from '../components/Toast';
import { Field, Panel, SectionHead, StatusTag } from '../components/UiPrimitives';
import { ActionsSourcesPanel } from './bridges/ActionsSourcesPanel';
import { BridgeCreateDrawer, SchemaValidateDrawer } from './bridges/BridgeDrawers';
import { ConnectorsPanel } from './bridges/ConnectorsPanel';
import { GrpcPluginsPanel } from './bridges/GrpcPluginsPanel';

interface BridgesSchemasViewProps {
  pollMs: number;
  refreshSeq: number;
}

export function BridgesSchemasView({ pollMs, refreshSeq }: BridgesSchemasViewProps) {
  const { t } = useI18n();
  const [subTab, setSubTab] = useState<'connectors' | 'actions' | 'plugins' | 'legacy'>('connectors');
  const [connectors, setConnectors] = useState<ConnectorInfo[]>([]);
  const [actions, setActions] = useState<ActionInfo[]>([]);
  const [sources, setSources] = useState<SourceInfo[]>([]);
  const [connectorPlugins, setConnectorPlugins] = useState<ConnectorPluginInfo[]>([]);
  const [bridges, setBridges] = useState<BridgeInfo[]>([]);
  const [schemas, setSchemas] = useState<SchemaInfo[]>([]);

  const [brOpen, setBrOpen] = useState(false);
  const [valSchema, setValSchema] = useState<string | null>(null);
  const [schName, setSchName] = useState('');
  const [schType, setSchType] = useState('json');
  const [schSrc, setSchSrc] = useState('{"type":"object","required":["temp","device_id"]}');

  const confirm = useConfirm();
  const notify = useToast();

  const load = useCallback(async (signal: AbortSignal) => {
    const loadConnectors = () => api<Paginated<ConnectorInfo>>('/api/v5/connectors', { signal });
    const loadPlugins = () => api<Paginated<ConnectorPluginInfo>>('/api/v5/connector_plugins', { signal });
    if (subTab === 'connectors') {
      const [configured, plugins] = await Promise.all([loadConnectors(), loadPlugins()]);
      setConnectors(configured.data);
      setConnectorPlugins(plugins.data);
    } else if (subTab === 'actions') {
      const [configured, outgoing, incoming] = await Promise.all([
        loadConnectors(),
        api<Paginated<ActionInfo>>('/api/v5/actions', { signal }),
        api<Paginated<SourceInfo>>('/api/v5/sources', { signal }),
      ]);
      setConnectors(configured.data);
      setActions(outgoing.data);
      setSources(incoming.data);
    } else if (subTab === 'plugins') {
      const plugins = await loadPlugins();
      setConnectorPlugins(plugins.data);
    } else {
      const [legacyBridges, registry] = await Promise.all([
        api<Paginated<BridgeInfo>>('/api/v5/bridges', { signal }),
        api<Paginated<SchemaInfo>>('/api/v5/schemas', { signal }),
      ]);
      setBridges(legacyBridges.data);
      setSchemas(registry.data);
    }
  }, [subTab]);

  const reload = usePoll(load, pollMs, true, `${refreshSeq}:${subTab}`);

  const statusLabel = (raw: string | undefined) => {
    const st = (raw || '').toLowerCase();
    if (st === 'connected') return t.common.connected;
    if (st === 'disconnected') return t.common.disconnected;
    if (st === 'running') return t.common.running;
    if (st === 'stopped') return t.common.stopped;
    return raw || t.bridges.unknown;
  };

  const circuitLabel = (raw: string | undefined) => {
    const st = (raw || 'closed').toLowerCase();
    if (st === 'closed') return t.bridges.circuitClosed;
    if (st === 'open') return t.bridges.circuitOpen;
    if (st === 'half_open') return t.bridges.circuitHalfOpen;
    return raw || t.bridges.circuitClosed;
  };

  const deleteBridge = async (id: string) => {
    const ok = await confirm({
      title: t.bridges.delBridgeTitle,
      message: t.bridges.delBridgeMsg.replace('{id}', id),
      confirmLabel: t.common.delete,
      danger: true,
    });
    if (!ok) return;
    try {
      await api(`/api/v5/bridges/${encPath(id)}`, { method: 'DELETE' });
      notify(t.bridges.bridgeDeleted);
      reload();
    } catch (err) {
      notify(err instanceof Error ? err.message : t.bridges.deleteFailed, 'error');
    }
  };

  const createSchema = async () => {
    try {
      await api('/api/v5/schemas', {
        method: 'POST',
        body: JSON.stringify({ name: schName.trim(), type: schType, source: schSrc, description: t.bridges.schemaDescDefault }),
      });
      setSchName('');
      notify(t.bridges.schemaCreated);
      reload();
    } catch (err) {
      notify(err instanceof Error ? err.message : t.bridges.schemaCreateFailed, 'error');
    }
  };

  const deleteSchema = async (name: string) => {
    const ok = await confirm({
      title: t.bridges.delSchemaTitle,
      message: t.bridges.delSchemaMsg.replace('{name}', name),
      confirmLabel: t.common.delete,
      danger: true,
    });
    if (!ok) return;
    try {
      await api(`/api/v5/schemas/${encPath(name)}`, { method: 'DELETE' });
      notify(t.bridges.schemaDeleted);
      reload();
    } catch (err) {
      notify(err instanceof Error ? err.message : t.bridges.deleteFailed, 'error');
    }
  };

  return (
    <div className="flex flex-col gap-5">
      <SectionHead
        title={t.bridges.title}
        subtitle={t.bridges.subtitle}
        actions={
          <>
            <SegmentedControl
              className="max-w-full overflow-x-auto"
              ariaLabel={t.bridges.viewAria}
              value={subTab}
              onChange={setSubTab}
              options={[
                { value: 'connectors', label: t.bridges.connectorsTab },
                { value: 'actions', label: t.bridges.actionsSourcesTab },
                { value: 'plugins', label: t.grpcPlugins.tabLabel },
                { value: 'legacy', label: t.bridges.legacyBridgesTab },
              ]}
            />
            {subTab === 'legacy' ? (
              <button type="button" className="btn btn-primary" onClick={() => setBrOpen(true)}>
                {t.bridges.newBridge}
              </button>
            ) : null}
          </>
        }
      />

      {subTab === 'connectors' ? (
        <ConnectorsPanel connectors={connectors} connectorPlugins={connectorPlugins} onChanged={reload} />
      ) : null}
      {subTab === 'actions' ? (
        <ActionsSourcesPanel connectors={connectors} actions={actions} sources={sources} onChanged={reload} />
      ) : null}
      {subTab === 'plugins' ? <GrpcPluginsPanel plugins={connectorPlugins} onChanged={reload} /> : null}

      {subTab === 'legacy' ? (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
          <Panel title={t.bridges.bridgesTitle} subtitle={t.bridges.bridgesSub}>
            {bridges.length ? (
              <div className="overflow-x-auto">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th scope="col">ID</th>
                      <th scope="col">{t.common.type}</th>
                      <th scope="col">{t.common.status}</th>
                      <th scope="col">{t.bridges.colCircuit}</th>
                      <th scope="col">{t.bridges.colBridgeMetrics}</th>
                      <th scope="col">{t.common.actions}</th>
                    </tr>
                  </thead>
                  <tbody>
                    {bridges.map((b) => (
                      <tr key={b.id}>
                        <td className="font-mono">{b.id}</td>
                        <td className="font-mono">{b.type}</td>
                        <td><StatusTag label={statusLabel(b.status)} tone={b.status === 'connected' ? 'ok' : 'warn'} /></td>
                        <td>{circuitLabel(b.circuit_state)}</td>
                        <td className="tabular-nums">
                          {fmtNum(b.metrics?.matched)} / {fmtNum(b.metrics?.success ?? b.metrics?.sent)} / {fmtNum(b.metrics?.failed)}
                        </td>
                        <td>
                          <button type="button" className="btn btn-danger" onClick={() => deleteBridge(b.id)}>
                            {t.common.delete}
                          </button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : (
              <EmptyState title={t.bridges.noBridges} />
            )}
          </Panel>

          <Panel title={t.bridges.schemasTitle} subtitle={t.bridges.schemasSub}>
            <div className="grid grid-cols-1 sm:grid-cols-[1fr_140px] gap-2.5 mb-2.5">
              <Field label={t.bridges.schemaName}>
                <input className="font-mono" value={schName} onChange={(e) => setSchName(e.target.value)} placeholder="sensor_v1" />
              </Field>
              <Field label={t.bridges.format}>
                <select value={schType} onChange={(e) => setSchType(e.target.value)}>
                  <option value="json">JSON Schema</option>
                  <option value="protobuf">Protobuf</option>
                  <option value="avro">Avro</option>
                </select>
              </Field>
            </div>
            <Field label={t.bridges.schemaDef} className="mb-3">
              <textarea rows={3} value={schSrc} onChange={(e) => setSchSrc(e.target.value)} />
            </Field>
            <div className="mb-4">
              <button type="button" className="btn" onClick={createSchema}>{t.bridges.registerSchema}</button>
            </div>
            {schemas.length ? (
              <div className="overflow-x-auto">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th scope="col">{t.common.name}</th>
                      <th scope="col">{t.bridges.format}</th>
                      <th scope="col">{t.common.description}</th>
                      <th scope="col">{t.common.actions}</th>
                    </tr>
                  </thead>
                  <tbody>
                    {schemas.map((s) => (
                      <tr key={s.name}>
                        <td className="font-mono">{s.name}</td>
                        <td>{s.type}</td>
                        <td>{s.description || '-'}</td>
                        <td>
                          <div className="inline-flex gap-1.5">
                            <button type="button" className="btn" onClick={() => setValSchema(s.name)}>{t.bridges.validate}</button>
                            <button type="button" className="btn btn-danger" onClick={() => deleteSchema(s.name)}>{t.common.delete}</button>
                          </div>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : (
              <EmptyState title={t.bridges.noSchemas} />
            )}
          </Panel>
        </div>
      ) : null}

      <BridgeCreateDrawer open={brOpen} onClose={() => setBrOpen(false)} onCreated={reload} />
      <SchemaValidateDrawer schemaName={valSchema} onClose={() => setValSchema(null)} />
    </div>
  );
}
