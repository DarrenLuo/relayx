import { useState } from 'react';
import { Code2, Plus, RefreshCw } from 'lucide-react';
import { api } from '../../lib/api';
import { encPath, fmtJson } from '../../lib/format';
import { useI18n } from '../../lib/i18n';
import type { ConnectorPluginInfo, PluginCapability } from '../../types/api';
import { useConfirm } from '../../components/ConfirmDialog';
import { Drawer } from '../../components/Drawer';
import { EmptyState } from '../../components/EmptyState';
import { useToast } from '../../components/Toast';
import { Field, Panel, StatusTag } from '../../components/UiPrimitives';

interface GrpcPluginsPanelProps {
  plugins: ConnectorPluginInfo[];
  onChanged: () => void;
}

export function GrpcPluginsPanel({ plugins, onChanged }: GrpcPluginsPanelProps) {
  const { t } = useI18n();
  const confirm = useConfirm();
  const notify = useToast();

  const [open, setOpen] = useState(false);
  const [inspectPlugin, setInspectPlugin] = useState<ConnectorPluginInfo | null>(null);
  const [endpoint, setEndpoint] = useState('http://127.0.0.1:50051');
  const [timeoutMs, setTimeoutMs] = useState('5000');
  const [tlsCaPem, setTlsCaPem] = useState('');
  const [busy, setBusy] = useState(false);
  const [refreshingId, setRefreshingId] = useState<string | null>(null);

  const capLabel = (cap: PluginCapability): string => {
    const low = String(cap).toLowerCase();
    if (low === 'sink') return t.grpcPlugins.capSink;
    if (low === 'source') return t.grpcPlugins.capSource;
    if (low === 'authn') return t.grpcPlugins.capAuthn;
    if (low === 'authz') return t.grpcPlugins.capAuthz;
    return cap;
  };

  const registerPlugin = async () => {
    const ep = endpoint.trim();
    if (!ep) return notify(t.grpcPlugins.endpointRequired, 'error');
    setBusy(true);
    try {
      await api('/api/v5/connector_plugins', {
        method: 'POST',
        body: JSON.stringify({
          endpoint: ep,
          timeout_ms: Math.max(500, Number(timeoutMs) || 5000),
          tls_ca_pem: tlsCaPem.trim() ? tlsCaPem.trim() : null,
        }),
      });
      setTlsCaPem('');
      setOpen(false);
      notify(t.grpcPlugins.registeredToast);
      onChanged();
    } catch (err) {
      notify(err instanceof Error ? err.message : t.grpcPlugins.registerFailed, 'error');
    } finally {
      setBusy(false);
    }
  };

  const refreshPlugin = async (pluginId: string) => {
    setRefreshingId(pluginId);
    try {
      await api(`/api/v5/connector_plugins/${encPath(pluginId)}/refresh`, {
        method: 'POST',
        body: '{}',
      });
      notify(t.grpcPlugins.refreshedToast);
      onChanged();
    } catch (err) {
      notify(err instanceof Error ? err.message : t.grpcPlugins.refreshFailed, 'error');
    } finally {
      setRefreshingId(null);
    }
  };

  const deletePlugin = async (pluginId: string) => {
    const ok = await confirm({
      title: t.grpcPlugins.deleteTitle,
      message: t.grpcPlugins.deleteMsg.replace('{id}', pluginId),
      confirmLabel: t.common.delete,
      danger: true,
    });
    if (!ok) return;
    try {
      await api(`/api/v5/connector_plugins/${encPath(pluginId)}`, { method: 'DELETE' });
      notify(t.grpcPlugins.deletedToast);
      onChanged();
    } catch (err) {
      notify(err instanceof Error ? err.message : t.grpcPlugins.deleteFailed, 'error');
    }
  };

  return (
    <>
      <Panel
        title={t.grpcPlugins.panelTitle}
        subtitle={t.grpcPlugins.panelSub}
        actions={
          <button type="button" className="btn btn-primary" onClick={() => setOpen(true)}>
            <Plus className="w-3.5 h-3.5" />
            <span>{t.grpcPlugins.registerBtn}</span>
          </button>
        }
      >
        {plugins.length ? (
          <div className="overflow-x-auto">
            <table className="data-table">
              <thead>
                <tr>
                  <th scope="col">{t.grpcPlugins.colPlugin}</th>
                  <th scope="col">{t.grpcPlugins.colEndpoint}</th>
                  <th scope="col">{t.grpcPlugins.colCapabilities}</th>
                  <th scope="col">{t.grpcPlugins.colSchemaFields}</th>
                  <th scope="col">{t.common.status}</th>
                  <th scope="col">{t.common.actions}</th>
                </tr>
              </thead>
              <tbody>
                {plugins.map((p) => {
                  const fieldCount = Object.keys(p.config_schema_json?.properties || {}).length;
                  return (
                    <tr key={p.plugin_id}>
                      <td>
                        <div className="font-mono font-semibold">{p.plugin_id}</div>
                        <div className="t-sm text-ink-2">
                          {p.display_name} v{p.version}
                        </div>
                        {p.description ? <div className="t-sm text-ink-3">{p.description}</div> : null}
                      </td>
                      <td className="font-mono t-sm whitespace-nowrap">{p.endpoint}</td>
                      <td>
                        <div className="flex flex-wrap gap-1.5">
                          {(p.capabilities || []).map((cap) => (
                            <span
                              key={cap}
                              className="px-2 py-0.5 rounded bg-subtle border border-line t-sm font-medium text-ink-1"
                            >
                              {capLabel(cap)}
                            </span>
                          ))}
                        </div>
                      </td>
                      <td className="tabular-nums">
                        {fieldCount} {t.grpcPlugins.fieldsSuffix}
                      </td>
                      <td>
                        <StatusTag
                          label={p.healthy ? t.grpcPlugins.healthy : t.grpcPlugins.unhealthy}
                          tone={p.healthy ? 'ok' : 'danger'}
                        />
                        {p.last_error ? (
                          <div className="t-sm text-danger max-w-[200px] truncate" title={p.last_error}>
                            {p.last_error}
                          </div>
                        ) : null}
                      </td>
                      <td>
                        <div className="inline-flex items-center gap-1.5">
                          <button type="button" className="btn btn-subtle" onClick={() => setInspectPlugin(p)}>
                            <Code2 className="w-3.5 h-3.5" />
                            <span>{t.grpcPlugins.inspectSchema}</span>
                          </button>
                          <button
                            type="button"
                            className="btn"
                            disabled={refreshingId === p.plugin_id}
                            onClick={() => refreshPlugin(p.plugin_id)}
                          >
                            <RefreshCw className="w-3.5 h-3.5" />
                            <span>{t.grpcPlugins.refreshSchema}</span>
                          </button>
                          <button type="button" className="btn btn-danger" onClick={() => deletePlugin(p.plugin_id)}>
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
          <EmptyState title={t.grpcPlugins.noPlugins} description={t.grpcPlugins.noPluginsDesc} />
        )}
      </Panel>

      <Drawer
        open={open}
        title={t.grpcPlugins.registerBtn}
        subtitle={t.grpcPlugins.registerSub}
        onClose={() => setOpen(false)}
      >
        <div className="flex flex-col gap-3.5">
          <Field label={t.grpcPlugins.endpoint}>
            <input
              className="font-mono"
              value={endpoint}
              onChange={(e) => setEndpoint(e.target.value)}
              placeholder={t.grpcPlugins.endpointPlaceholder}
            />
          </Field>
          <Field label={t.grpcPlugins.timeoutMs}>
            <input
              type="number"
              min={500}
              value={timeoutMs}
              onChange={(e) => setTimeoutMs(e.target.value)}
            />
          </Field>
          <Field label={t.grpcPlugins.tlsCaPem}>
            <textarea
              rows={4}
              className="font-mono"
              value={tlsCaPem}
              onChange={(e) => setTlsCaPem(e.target.value)}
              placeholder={t.grpcPlugins.tlsCaPlaceholder}
            />
          </Field>
          <div className="flex justify-end gap-2 pt-3 border-t border-line">
            <button type="button" className="btn" onClick={() => setOpen(false)}>
              {t.common.cancel}
            </button>
            <button type="button" className="btn btn-primary" disabled={busy} onClick={registerPlugin}>
              {t.grpcPlugins.registerBtn}
            </button>
          </div>
        </div>
      </Drawer>

      <Drawer
        open={inspectPlugin !== null}
        title={inspectPlugin ? `${t.grpcPlugins.schemaTitle}: ${inspectPlugin.plugin_id}` : t.grpcPlugins.schemaTitle}
        subtitle={inspectPlugin?.endpoint}
        onClose={() => setInspectPlugin(null)}
      >
        <pre className="code-box">{fmtJson(inspectPlugin?.config_schema_json ?? {})}</pre>
      </Drawer>
    </>
  );
}
