import { useCallback, useState } from 'react';
import { api, usePoll } from '../lib/api';
import { encPath, fmtNum } from '../lib/format';
import { useI18n } from '../lib/i18n';
import type { NamespaceInfo, Paginated, PluginInfo } from '../types/api';
import { useConfirm } from '../components/ConfirmDialog';
import { EmptyState } from '../components/EmptyState';
import { useToast } from '../components/Toast';
import { Field, Panel, SectionHead } from '../components/UiPrimitives';
import { PluginsPanel } from './enterprise/PluginsPanel';

interface EnterpriseOpsViewProps {
  pollMs: number;
  refreshSeq: number;
}

export function EnterpriseOpsView({ pollMs, refreshSeq }: EnterpriseOpsViewProps) {
  const { t } = useI18n();
  const [namespaces, setNamespaces] = useState<NamespaceInfo[]>([]);
  const [plugins, setPlugins] = useState<PluginInfo[]>([]);

  const [nsName, setNsName] = useState('');
  const [nsPrefix, setNsPrefix] = useState('');
  const [nsMaxSess, setNsMaxSess] = useState('1000');
  const [nsMaxMsg, setNsMaxMsg] = useState('500');

  const confirm = useConfirm();
  const notify = useToast();

  const load = useCallback(async (signal?: AbortSignal) => {
    const [nsRes, plRes] = await Promise.all([
      api<Paginated<NamespaceInfo>>('/api/v5/namespaces', { signal }),
      api<Paginated<PluginInfo>>('/api/v5/plugins', { signal }),
    ]);
    setNamespaces(nsRes.data || []);
    setPlugins(plRes.data || []);
  }, []);

  const reload = usePoll(load, pollMs, true, refreshSeq);

  const saveNamespace = async () => {
    try {
      const name = nsName.trim();
      await api('/api/v5/namespaces', {
        method: 'POST',
        body: JSON.stringify({
          name,
          enabled: true,
          mountpoint_prefix: nsPrefix.trim() || (name ? `${name}/` : ''),
          max_sessions: Number(nsMaxSess) || 0,
          max_messages_per_sec: Number(nsMaxMsg) || 0,
        }),
      });
      setNsName('');
      setNsPrefix('');
      notify(t.enterpriseOps.nsSaved);
      reload();
    } catch (err) {
      notify(err instanceof Error ? err.message : t.cluster.opFail, 'error');
    }
  };

  const deleteNamespace = async (name: string) => {
    const ok = await confirm({
      title: t.enterpriseOps.deleteNsTitle,
      message: t.enterpriseOps.deleteNsMsg.replace('{name}', name),
      confirmLabel: t.common.delete,
      danger: true,
    });
    if (!ok) return;
    try {
      await api(`/api/v5/namespaces/${encPath(name)}`, { method: 'DELETE' });
      notify(t.enterpriseOps.nsDeleted);
      reload();
    } catch (err) {
      notify(err instanceof Error ? err.message : t.cluster.opFail, 'error');
    }
  };

  return (
    <div className="flex flex-col gap-5">
      <SectionHead
        title={t.enterpriseOps.title}
        subtitle={t.enterpriseOps.subtitle}
        actions={
          <button type="button" className="btn" onClick={reload}>
            {t.common.refresh}
          </button>
        }
      />

      <Panel title={t.enterpriseOps.nsTitle} subtitle={t.enterpriseOps.nsSub}>
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-[1fr_1fr_120px_120px_auto] gap-2.5 items-end mb-4">
          <Field label={t.enterpriseOps.nsName}>
            <input className="font-mono" value={nsName} onChange={(e) => setNsName(e.target.value)} placeholder="tenant-a" />
          </Field>
          <Field label={t.enterpriseOps.mountpoint}>
            <input className="font-mono" value={nsPrefix} onChange={(e) => setNsPrefix(e.target.value)} placeholder="tenant-a/" />
          </Field>
          <Field label={t.enterpriseOps.maxSessions}>
            <input type="number" min={0} value={nsMaxSess} onChange={(e) => setNsMaxSess(e.target.value)} />
          </Field>
          <Field label={t.enterpriseOps.maxMsgRate}>
            <input type="number" min={0} value={nsMaxMsg} onChange={(e) => setNsMaxMsg(e.target.value)} />
          </Field>
          <button type="button" className="btn btn-primary" onClick={saveNamespace}>
            {t.enterpriseOps.saveNs}
          </button>
        </div>

        {namespaces.length ? (
          <div className="overflow-x-auto">
            <table className="data-table">
              <thead>
                <tr>
                  <th scope="col">{t.common.name}</th>
                  <th scope="col">{t.enterpriseOps.mountpoint}</th>
                  <th scope="col">{t.enterpriseOps.colSessionsCap}</th>
                  <th scope="col">{t.enterpriseOps.colMsgsInOut}</th>
                  <th scope="col">{t.enterpriseOps.colRateLimited}</th>
                  <th scope="col">{t.common.actions}</th>
                </tr>
              </thead>
              <tbody>
                {namespaces.map((n) => (
                  <tr key={n.name}>
                    <td className="font-mono font-semibold">{n.name}</td>
                    <td className="font-mono">{n.mountpoint_prefix || '-'}</td>
                    <td className="tabular-nums">
                      {fmtNum(n.active_sessions)} / {fmtNum(n.max_sessions)}
                    </td>
                    <td className="tabular-nums">
                      {fmtNum(n.messages_in)} / {fmtNum(n.messages_out)}
                    </td>
                    <td className="tabular-nums">{fmtNum(n.rate_limited)}</td>
                    <td>
                      <button type="button" className="btn btn-danger" onClick={() => deleteNamespace(n.name)}>
                        {t.common.delete}
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <EmptyState title={t.enterpriseOps.noNs} />
        )}
      </Panel>

      <PluginsPanel plugins={plugins} onChanged={reload} />
    </div>
  );
}
