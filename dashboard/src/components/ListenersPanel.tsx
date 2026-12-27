import { useState } from 'react';
import { api } from '../lib/api';
import { encPath, fmtNum } from '../lib/format';
import { useI18n } from '../lib/i18n';
import type { ListenerInfo } from '../types/api';
import { useConfirm } from './ConfirmDialog';
import { Drawer } from './Drawer';
import { EmptyState } from './EmptyState';
import { useToast } from './Toast';
import { Field, Panel, StatusTag, ToggleSwitch } from './UiPrimitives';

interface ListenersPanelProps {
  listeners: ListenerInfo[];
  onChanged: () => void;
}

export function ListenersPanel({ listeners, onChanged }: ListenersPanelProps) {
  const { t } = useI18n();
  const confirm = useConfirm();
  const notify = useToast();

  const [addOpen, setAddOpen] = useState(false);
  const [newId, setNewId] = useState('');
  const [kind, setKind] = useState<'tcp' | 'tls' | 'ws' | 'wss' | 'quic'>('tcp');
  const [bindAddr, setBindAddr] = useState('0.0.0.0:1885');
  const [maxConns, setMaxConns] = useState('102400');
  const [maxRate, setMaxRate] = useState('1000');
  const [wsPath, setWsPath] = useState('/mqtt');
  const [certPath, setCertPath] = useState('');
  const [keyPath, setKeyPath] = useState('');
  const [caPath, setCaPath] = useState('');
  const [proxyProto, setProxyProto] = useState(false);
  const [enabled, setEnabled] = useState(true);

  const [editTarget, setEditTarget] = useState<ListenerInfo | null>(null);
  const [editMaxConns, setEditMaxConns] = useState('102400');
  const [editMaxRate, setEditMaxRate] = useState('1000');

  const createListener = async () => {
    const id = newId.trim() || `${kind}:custom`;
    const body: Record<string, unknown> = {
      id,
      kind,
      bind_addr: bindAddr.trim(),
      enabled,
      max_connections: Number(maxConns) || 102400,
      max_conn_rate: Number(maxRate) || 1000,
      proxy_protocol: proxyProto,
    };
    if (kind === 'ws' || kind === 'wss') body.ws_path = wsPath.trim() || '/mqtt';
    if (kind === 'tls' || kind === 'wss' || kind === 'quic') {
      if (certPath.trim()) body.tls_cert_path = certPath.trim();
      if (keyPath.trim()) body.tls_key_path = keyPath.trim();
      if (caPath.trim()) body.tls_ca_cert_path = caPath.trim();
    }
    try {
      await api('/api/v5/listeners', { method: 'POST', body: JSON.stringify(body) });
      setNewId('');
      setAddOpen(false);
      notify(t.configs.listenerCreated.replace('{id}', id));
      onChanged();
    } catch (err) {
      notify(err instanceof Error ? err.message : t.configs.opFail, 'error');
    }
  };

  const lifecycleAction = async (id: string, action: 'start' | 'stop' | 'restart') => {
    try {
      await api(`/api/v5/listeners/${encPath(id)}/${action}`, { method: 'POST', body: '{}' });
      const actLabel = action === 'start' ? t.common.start : action === 'stop' ? t.common.stop : t.common.restart;
      notify(t.configs.listenerActionOk.replace('{id}', id).replace('{action}', actLabel));
      onChanged();
    } catch (err) {
      notify(err instanceof Error ? err.message : t.configs.opFail, 'error');
    }
  };

  const saveLimits = async () => {
    if (!editTarget) return;
    try {
      await api(`/api/v5/listeners/${encPath(editTarget.id)}`, {
        method: 'PUT',
        body: JSON.stringify({
          max_connections: Number(editMaxConns) || 102400,
          max_conn_rate: Number(editMaxRate) || 1000,
        }),
      });
      notify(t.configs.limitsUpdated.replace('{id}', editTarget.id));
      setEditTarget(null);
      onChanged();
    } catch (err) {
      notify(err instanceof Error ? err.message : t.configs.opFail, 'error');
    }
  };

  const deleteListener = async (id: string) => {
    const ok = await confirm({
      title: t.configs.deleteListenerTitle,
      message: t.configs.deleteListenerMsg.replace('{id}', id),
      confirmLabel: t.common.delete,
      danger: true,
    });
    if (!ok) return;
    try {
      await api(`/api/v5/listeners/${encPath(id)}`, { method: 'DELETE' });
      notify(t.configs.listenerDeleted.replace('{id}', id));
      onChanged();
    } catch (err) {
      notify(err instanceof Error ? err.message : t.configs.opFail, 'error');
    }
  };

  const needsTls = kind === 'tls' || kind === 'wss' || kind === 'quic';
  const needsWs = kind === 'ws' || kind === 'wss';

  return (
    <>
      <Panel
        title={t.configs.listenersTitle}
        subtitle={t.configs.listenersSub}
        actions={
          <>
            <button type="button" className="btn" onClick={onChanged}>
              {t.common.refresh}
            </button>
            <button type="button" className="btn btn-primary" onClick={() => setAddOpen(true)}>
              {t.configs.addListener}
            </button>
          </>
        }
      >
        {listeners.length ? (
          <div className="overflow-x-auto">
            <table className="data-table">
              <thead>
                <tr>
                  <th scope="col">ID</th>
                  <th scope="col">{t.common.type}</th>
                  <th scope="col">{t.configs.colBindAddr}</th>
                  <th scope="col">{t.common.status}</th>
                  <th scope="col">{t.configs.colConnsMax}</th>
                  <th scope="col">{t.overview.colNode}</th>
                  <th scope="col">{t.common.actions}</th>
                </tr>
              </thead>
              <tbody>
                {listeners.map((l) => (
                  <tr key={l.id}>
                    <td className="font-mono font-semibold">{l.id}</td>
                    <td className="font-mono">{l.kind || l.type}</td>
                    <td className="font-mono">{l.bind_addr || l.bind}</td>
                    <td>
                      <StatusTag label={l.running ? t.common.running : t.common.stopped} tone={l.running ? 'ok' : 'warn'} />
                    </td>
                    <td className="tabular-nums">
                      {l.current_connections != null ? fmtNum(l.current_connections) : '-'}
                      {l.max_connections ? ` / ${fmtNum(l.max_connections)}` : ''}
                    </td>
                    <td className="font-mono">{l.node}</td>
                    <td>
                      <div className="inline-flex gap-1.5">
                        <button type="button" className="btn" onClick={() => lifecycleAction(l.id, l.running ? 'stop' : 'start')}>
                          {l.running ? t.common.stop : t.common.start}
                        </button>
                        <button type="button" className="btn btn-subtle" onClick={() => lifecycleAction(l.id, 'restart')}>
                          {t.common.restart}
                        </button>
                        <button
                          type="button"
                          className="btn btn-subtle"
                          onClick={() => {
                            setEditTarget(l);
                            setEditMaxConns(String(l.max_connections ?? 102400));
                            setEditMaxRate(String(l.max_conn_rate ?? 1000));
                          }}
                        >
                          {t.configs.editLimit}
                        </button>
                        <button type="button" className="btn btn-danger" onClick={() => deleteListener(l.id)}>
                          {t.common.delete}
                        </button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <EmptyState title={t.configs.noListeners} />
        )}
      </Panel>

      <Drawer open={addOpen} title={t.configs.addListener} subtitle="POST /api/v5/listeners" onClose={() => setAddOpen(false)}>
        <div className="flex flex-col gap-3.5">
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <Field label={t.configs.listenerId}>
              <input className="font-mono" value={newId} onChange={(e) => setNewId(e.target.value)} placeholder="tcp:edge1" />
            </Field>
            <Field label={t.configs.protocolKind}>
              <select value={kind} onChange={(e) => setKind(e.target.value as 'tcp' | 'tls' | 'ws' | 'wss' | 'quic')}>
                <option value="tcp">tcp</option>
                <option value="tls">tls</option>
                <option value="ws">ws</option>
                <option value="wss">wss</option>
                <option value="quic">quic</option>
              </select>
            </Field>
          </div>
          <Field label={t.configs.colBindAddr}>
            <input className="font-mono" value={bindAddr} onChange={(e) => setBindAddr(e.target.value)} placeholder="0.0.0.0:1885" />
          </Field>
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <Field label={t.configs.maxConns}>
              <input type="number" min={1} value={maxConns} onChange={(e) => setMaxConns(e.target.value)} />
            </Field>
            <Field label={t.configs.maxConnRate}>
              <input type="number" min={1} value={maxRate} onChange={(e) => setMaxRate(e.target.value)} />
            </Field>
          </div>
          {needsWs ? (
            <Field label={t.configs.wsPath}>
              <input className="font-mono" value={wsPath} onChange={(e) => setWsPath(e.target.value)} />
            </Field>
          ) : null}
          {needsTls ? (
            <>
              <Field label={t.configs.tlsCertPath}>
                <input className="font-mono" value={certPath} onChange={(e) => setCertPath(e.target.value)} placeholder="/etc/certs/server.pem" />
              </Field>
              <Field label={t.configs.tlsKeyPath}>
                <input className="font-mono" value={keyPath} onChange={(e) => setKeyPath(e.target.value)} placeholder="/etc/certs/server.key" />
              </Field>
              <Field label={t.configs.tlsCaPath}>
                <input className="font-mono" value={caPath} onChange={(e) => setCaPath(e.target.value)} placeholder="/etc/certs/ca.pem" />
              </Field>
            </>
          ) : null}
          <ToggleSwitch label={t.configs.proxyProtocol} checked={proxyProto} onChange={setProxyProto} />
          <ToggleSwitch label={t.configs.startImmediately} checked={enabled} onChange={setEnabled} />
          <div className="pt-2 border-t border-line">
            <button type="button" className="btn btn-primary" onClick={createListener}>
              {t.configs.addListener}
            </button>
          </div>
        </div>
      </Drawer>

      <Drawer
        open={editTarget !== null}
        title={editTarget ? `${t.configs.limitsTitle}: ${editTarget.id}` : t.configs.limitsTitle}
        subtitle="PUT /api/v5/listeners/{id}"
        onClose={() => setEditTarget(null)}
      >
        <div className="flex flex-col gap-4">
          <Field label={t.configs.maxConns}>
            <input type="number" min={1} value={editMaxConns} onChange={(e) => setEditMaxConns(e.target.value)} />
          </Field>
          <Field label={t.configs.maxConnRate}>
            <input type="number" min={1} value={editMaxRate} onChange={(e) => setEditMaxRate(e.target.value)} />
          </Field>
          <div className="pt-2 border-t border-line">
            <button type="button" className="btn btn-primary" onClick={saveLimits}>
              {t.common.save}
            </button>
          </div>
        </div>
      </Drawer>
    </>
  );
}
