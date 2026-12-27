import { useState } from 'react';
import { api } from '../../lib/api';
import { encPath, fmtNum } from '../../lib/format';
import { useI18n } from '../../lib/i18n';
import type { ActionInfo, ConnectorInfo, SourceInfo } from '../../types/api';
import { useConfirm } from '../../components/ConfirmDialog';
import { Drawer } from '../../components/Drawer';
import { EmptyState } from '../../components/EmptyState';
import { useToast } from '../../components/Toast';
import { Field, Panel, StatusTag } from '../../components/UiPrimitives';

interface ActionsSourcesPanelProps {
  connectors: ConnectorInfo[];
  actions: ActionInfo[];
  sources: SourceInfo[];
  onChanged: () => void;
}

export function ActionsSourcesPanel({
  connectors,
  actions,
  sources,
  onChanged,
}: ActionsSourcesPanelProps) {
  const { t } = useI18n();
  const confirm = useConfirm();
  const notify = useToast();

  const [drawerKind, setDrawerKind] = useState<'action' | 'source' | null>(null);
  const [resName, setResName] = useState('');
  const [connName, setConnName] = useState('');
  const [desc, setDesc] = useState('');
  const [paramsJson, setParamsJson] = useState('{"topic": "telemetry/out"}');

  const openDrawer = (kind: 'action' | 'source') => {
    setConnName(connectors[0]?.name || '');
    setParamsJson(kind === 'action' ? '{"topic": "telemetry/out"}' : '{"topic": "events/in"}');
    setDrawerKind(kind);
  };

  const createResource = async () => {
    if (!drawerKind) return;
    const path = drawerKind === 'action' ? '/api/v5/actions' : '/api/v5/sources';
    try {
      const parameters = paramsJson.trim() ? (JSON.parse(paramsJson) as Record<string, unknown>) : {};
      await api(path, {
        method: 'POST',
        body: JSON.stringify({
          name: resName.trim(),
          connector: connName.trim(),
          enabled: true,
          description: desc.trim(),
          parameters,
        }),
      });
      setResName('');
      setDesc('');
      setDrawerKind(null);
      notify(drawerKind === 'action' ? t.bridges.actionCreated : t.bridges.sourceCreated);
      onChanged();
    } catch (err) {
      notify(err instanceof Error ? err.message : t.bridges.createFailed, 'error');
    }
  };

  const deleteResource = async (kind: 'action' | 'source', name: string) => {
    const ok = await confirm({
      title: kind === 'action' ? t.bridges.delActionTitle : t.bridges.delSourceTitle,
      message: (kind === 'action' ? t.bridges.delActionMsg : t.bridges.delSourceMsg).replace('{name}', name),
      confirmLabel: t.common.delete,
      danger: true,
    });
    if (!ok) return;
    const base = kind === 'action' ? '/api/v5/actions' : '/api/v5/sources';
    try {
      await api(`${base}/${encPath(name)}`, { method: 'DELETE' });
      notify((kind === 'action' ? t.bridges.actionDeleted : t.bridges.sourceDeleted).replace('{name}', name));
      onChanged();
    } catch (err) {
      notify(err instanceof Error ? err.message : t.bridges.deleteFailed, 'error');
    }
  };

  return (
    <>
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <Panel
          title={t.bridges.actionsTitle}
          subtitle={t.bridges.actionsSub}
          actions={
            <button type="button" className="btn btn-primary" onClick={() => openDrawer('action')}>
              {t.bridges.newAction}
            </button>
          }
        >
          {actions.length ? (
            <div className="overflow-x-auto">
              <table className="data-table">
                <thead>
                  <tr>
                    <th scope="col">{t.common.name}</th>
                    <th scope="col">{t.bridges.colConnector}</th>
                    <th scope="col">{t.common.status}</th>
                    <th scope="col">{t.rules.okFail}</th>
                    <th scope="col">{t.common.actions}</th>
                  </tr>
                </thead>
                <tbody>
                  {actions.map((a) => (
                    <tr key={a.name}>
                      <td className="font-mono font-semibold">{a.name}</td>
                      <td className="font-mono">{a.connector}</td>
                      <td>
                        <StatusTag label={a.enabled ? t.common.enabled : t.common.disabled} tone={a.enabled ? 'ok' : 'neutral'} />
                      </td>
                      <td className="tabular-nums">
                        {fmtNum(a.metrics?.success)} / {fmtNum(a.metrics?.failed)}
                      </td>
                      <td>
                        <button type="button" className="btn btn-danger" onClick={() => deleteResource('action', a.name)}>
                          {t.common.delete}
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : (
            <EmptyState title={t.bridges.noActions} />
          )}
        </Panel>

        <Panel
          title={t.bridges.sourcesTitle}
          subtitle={t.bridges.sourcesSub}
          actions={
            <button type="button" className="btn btn-primary" onClick={() => openDrawer('source')}>
              {t.bridges.newSource}
            </button>
          }
        >
          {sources.length ? (
            <div className="overflow-x-auto">
              <table className="data-table">
                <thead>
                  <tr>
                    <th scope="col">{t.common.name}</th>
                    <th scope="col">{t.bridges.colConnector}</th>
                    <th scope="col">{t.common.status}</th>
                    <th scope="col">{t.bridges.colRecvFail}</th>
                    <th scope="col">{t.common.actions}</th>
                  </tr>
                </thead>
                <tbody>
                  {sources.map((s) => (
                    <tr key={s.name}>
                      <td className="font-mono font-semibold">{s.name}</td>
                      <td className="font-mono">{s.connector}</td>
                      <td>
                        <StatusTag label={s.enabled ? t.common.enabled : t.common.disabled} tone={s.enabled ? 'ok' : 'neutral'} />
                      </td>
                      <td className="tabular-nums">
                        {fmtNum(s.metrics?.received)} / {fmtNum(s.metrics?.failed)}
                      </td>
                      <td>
                        <button type="button" className="btn btn-danger" onClick={() => deleteResource('source', s.name)}>
                          {t.common.delete}
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : (
            <EmptyState title={t.bridges.noSources} />
          )}
        </Panel>
      </div>

      <Drawer
        open={drawerKind !== null}
        title={drawerKind === 'action' ? t.bridges.newAction : t.bridges.newSource}
        subtitle={drawerKind === 'action' ? 'POST /api/v5/actions' : 'POST /api/v5/sources'}
        onClose={() => setDrawerKind(null)}
      >
        <div className="flex flex-col gap-4">
          <Field label={t.bridges.resName}>
            <input className="font-mono" value={resName} onChange={(e) => setResName(e.target.value)} placeholder="telemetry-sink" />
          </Field>
          <Field label={t.bridges.colConnector}>
            {connectors.length ? (
              <select value={connName} onChange={(e) => setConnName(e.target.value)}>
                {connectors.map((c) => (
                  <option key={c.name} value={c.name}>{c.name} ({c.kind || c.type})</option>
                ))}
              </select>
            ) : (
              <input className="font-mono" value={connName} onChange={(e) => setConnName(e.target.value)} placeholder={t.bridges.connName} />
            )}
          </Field>
          <Field label={t.common.description}>
            <input value={desc} onChange={(e) => setDesc(e.target.value)} />
          </Field>
          <Field label={t.bridges.paramsJson}>
            <textarea rows={5} value={paramsJson} onChange={(e) => setParamsJson(e.target.value)} />
          </Field>
          <div className="pt-2 border-t border-line">
            <button type="button" className="btn btn-primary" onClick={createResource}>
              {t.common.create}
            </button>
          </div>
        </div>
      </Drawer>
    </>
  );
}
