import { useState } from 'react';
import { api } from '../../lib/api';
import { encPath, fmtNum } from '../../lib/format';
import { useI18n } from '../../lib/i18n';
import type { ExHookServer } from '../../types/api';
import { useConfirm } from '../../components/ConfirmDialog';
import { EmptyState } from '../../components/EmptyState';
import { useToast } from '../../components/Toast';
import { Field, Panel, StatusTag } from '../../components/UiPrimitives';

interface ExhookPanelProps {
  exhooks: ExHookServer[];
  onChanged: () => void;
}

export function ExhookPanel({ exhooks, onChanged }: ExhookPanelProps) {
  const { t } = useI18n();
  const [exName, setExName] = useState('');
  const [exUrl, setExUrl] = useState('');
  const [exProto, setExProto] = useState('http_json');
  const [exPrio, setExPrio] = useState('100');
  const [exHooks, setExHooks] = useState('message.publish,client.authenticate');
  const confirm = useConfirm();
  const notify = useToast();

  const createExhook = async () => {
    try {
      const hooks = exHooks
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean)
        .map((name) => ({ name, topics: [] }));
      await api('/api/v5/exhook', {
        method: 'POST',
        body: JSON.stringify({
          name: exName.trim(),
          url: exUrl.trim(),
          protocol: exProto,
          priority: Number(exPrio),
          enable: true,
          hooks,
        }),
      });
      setExName('');
      setExUrl('');
      notify(t.gateways.exCreated);
      onChanged();
    } catch (err) {
      notify(err instanceof Error ? err.message : t.gateways.exCreateFailed, 'error');
    }
  };

  const toggleExhook = async (s: ExHookServer) => {
    try {
      await api(`/api/v5/exhook/${encPath(s.name)}`, {
        method: 'PUT',
        body: JSON.stringify({ enable: !s.enable }),
      });
      onChanged();
    } catch (err) {
      notify(err instanceof Error ? err.message : t.rules.updateFailed, 'error');
    }
  };

  const moveFront = async (name: string) => {
    try {
      await api(`/api/v5/exhook/${encPath(name)}/move`, {
        method: 'POST',
        body: JSON.stringify({ position: 'front' }),
      });
      onChanged();
    } catch (err) {
      notify(err instanceof Error ? err.message : t.gateways.exReorderFailed, 'error');
    }
  };

  const deleteExhook = async (name: string) => {
    const ok = await confirm({
      title: t.gateways.exDelTitle,
      message: t.gateways.exDelMsg.replace('{name}', name),
      confirmLabel: t.common.delete,
      danger: true,
    });
    if (!ok) return;
    try {
      await api(`/api/v5/exhook/${encPath(name)}`, { method: 'DELETE' });
      notify(t.gateways.exDeleted);
      onChanged();
    } catch (err) {
      notify(err instanceof Error ? err.message : t.bridges.deleteFailed, 'error');
    }
  };

  const statusText = (s: ExHookServer) => {
    const st = (s.status || '').toLowerCase();
    if (st === 'connected') return t.common.connected;
    if (st === 'disconnected') return t.common.disconnected;
    if (st === 'disabled') return t.common.disabled;
    if (st === 'running') return t.common.running;
    if (st === 'stopped') return t.common.stopped;
    return s.status || (s.enable ? t.common.connected : t.common.disabled);
  };

  return (
    <Panel title={t.gateways.exTitle} subtitle={t.gateways.exSub}>
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-[1fr_1.4fr_140px_90px_1.4fr_auto] gap-2.5 items-end mb-4">
        <Field label={t.gateways.exServerName}>
          <input className="font-mono" value={exName} onChange={(e) => setExName(e.target.value)} placeholder="auth-hook" />
        </Field>
        <Field label={t.gateways.exUrl}>
          <input className="font-mono" value={exUrl} onChange={(e) => setExUrl(e.target.value)} placeholder="http://127.0.0.1:9100" />
        </Field>
        <Field label={t.gateways.colProtocol}>
          <select value={exProto} onChange={(e) => setExProto(e.target.value)}>
            <option value="http_json">http_json</option>
            <option value="grpc_compat">grpc_compat</option>
          </select>
        </Field>
        <Field label={t.gateways.colPriority}>
          <input type="number" value={exPrio} onChange={(e) => setExPrio(e.target.value)} />
        </Field>
        <Field label={t.gateways.exHooksCsv}>
          <input className="font-mono" value={exHooks} onChange={(e) => setExHooks(e.target.value)} />
        </Field>
        <button type="button" className="btn btn-primary" onClick={createExhook}>
          {t.gateways.exRegister}
        </button>
      </div>

      {exhooks.length ? (
        <div className="overflow-x-auto">
          <table className="data-table">
            <thead>
              <tr>
                <th scope="col">{t.common.name}</th>
                <th scope="col">{t.gateways.exUrl}</th>
                <th scope="col">{t.gateways.colProtocol}</th>
                <th scope="col">{t.gateways.colPriority}</th>
                <th scope="col">{t.common.status}</th>
                <th scope="col">{t.rules.okFail}</th>
                <th scope="col">{t.common.actions}</th>
              </tr>
            </thead>
            <tbody>
              {exhooks.map((s) => (
                <tr key={s.name}>
                  <td className="font-mono font-semibold">{s.name}</td>
                  <td className="font-mono">{s.url}</td>
                  <td>{s.protocol}</td>
                  <td className="tabular-nums">{s.priority}</td>
                  <td>
                    <StatusTag label={statusText(s)} tone={s.enable ? 'ok' : 'warn'} />
                  </td>
                  <td className="tabular-nums">
                    {fmtNum(s.metrics?.succeed)} / {fmtNum(s.metrics?.failed)}
                  </td>
                  <td>
                    <div className="inline-flex gap-1.5">
                      <button type="button" className="btn" onClick={() => toggleExhook(s)}>
                        {s.enable ? t.common.disable : t.common.enable}
                      </button>
                      <button type="button" className="btn btn-subtle" onClick={() => moveFront(s.name)}>
                        {t.gateways.exFront}
                      </button>
                      <button type="button" className="btn btn-danger" onClick={() => deleteExhook(s.name)}>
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
        <EmptyState title={t.gateways.noExhooks} />
      )}
    </Panel>
  );
}
