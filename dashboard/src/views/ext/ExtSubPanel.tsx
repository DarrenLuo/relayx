import { useCallback, useState } from 'react';
import { Play, Plus, Square } from 'lucide-react';
import { api, usePoll } from '../../lib/api';
import { encPath, fmtBytes, fmtNum } from '../../lib/format';
import { useI18n } from '../../lib/i18n';
import type { ExtSubManagerMetrics, ExtSubSpec, ExtSubView, Paginated } from '../../types/api';
import { useConfirm } from '../../components/ConfirmDialog';
import { Drawer } from '../../components/Drawer';
import { EmptyState } from '../../components/EmptyState';
import { useToast } from '../../components/Toast';
import { Field, KvGrid, Panel, StatusTag, ToggleSwitch, type StatusTone } from '../../components/UiPrimitives';

interface ExtSubListResponse extends Paginated<ExtSubView> {
  metrics?: ExtSubManagerMetrics;
}

const EMPTY_FORM: {
  name: string;
  source_type: ExtSubSpec['source_type'];
  remote_endpoint: string;
  remote_topic: string;
  local_topic_prefix: string;
  qos: number;
  enabled: boolean;
} = {
  name: '',
  source_type: 'mqtt',
  remote_endpoint: 'mqtt://127.0.0.1:1883',
  remote_topic: 'telemetry/#',
  local_topic_prefix: 'ext/remote/',
  qos: 1,
  enabled: true,
};

export function ExtSubPanel({ pollMs, refreshSeq }: { pollMs: number; refreshSeq: number }) {
  const { t } = useI18n();
  const confirm = useConfirm();
  const notify = useToast();

  const [items, setItems] = useState<ExtSubView[]>([]);
  const [metrics, setMetrics] = useState<ExtSubManagerMetrics>({});
  const [drawerOpen, setDrawerOpen] = useState(false);
  const [form, setForm] = useState(EMPTY_FORM);

  const load = useCallback(async (signal?: AbortSignal) => {
    const res = await api<ExtSubListResponse>('/api/v5/extsub', { signal }).catch(() => ({ data: [], metrics: {} }));
    setItems(res.data || []);
    setMetrics(res.metrics || {});
  }, []);

  const reload = usePoll(load, pollMs, true, refreshSeq);

  const statusMeta = (st: ExtSubView['status']): { label: string; tone: StatusTone } => {
    if (st === 'running') return { label: t.common.running, tone: 'ok' };
    if (st === 'error') return { label: t.extensionsHub.statusError, tone: 'danger' };
    return { label: t.common.stopped, tone: 'neutral' };
  };

  const createSub = async () => {
    const name = form.name.trim();
    if (!name) return notify(t.extensionsHub.extNameRequired, 'error');
    if (!form.remote_endpoint.trim() || !form.remote_topic.trim()) {
      return notify(t.extensionsHub.extFieldsRequired, 'error');
    }
    try {
      await api('/api/v5/extsub', {
        method: 'POST',
        body: JSON.stringify({
          name,
          source_type: form.source_type,
          remote_endpoint: form.remote_endpoint.trim(),
          remote_topic: form.remote_topic.trim(),
          local_topic_prefix: form.local_topic_prefix.trim(),
          qos: form.qos,
          enabled: form.enabled,
        }),
      });
      setForm(EMPTY_FORM);
      setDrawerOpen(false);
      notify(t.extensionsHub.extCreated);
      reload();
    } catch (err) {
      notify(err instanceof Error ? err.message : t.extensionsHub.extCreateFailed, 'error');
    }
  };

  const lifecycleAction = async (name: string, op: 'start' | 'stop') => {
    try {
      await api(`/api/v5/extsub/${encPath(name)}/${op}`, { method: 'POST' });
      notify(op === 'start' ? t.extensionsHub.extStarted : t.extensionsHub.extStopped);
      reload();
    } catch (err) {
      notify(err instanceof Error ? err.message : t.extensionsHub.extActionFailed, 'error');
    }
  };

  const deleteSub = async (name: string) => {
    const ok = await confirm({
      title: t.extensionsHub.extDeleteTitle,
      message: `${t.extensionsHub.extDeleteMsg} (${name})`,
      confirmLabel: t.common.delete,
      danger: true,
    });
    if (!ok) return;
    try {
      await api(`/api/v5/extsub/${encPath(name)}`, { method: 'DELETE' });
      notify(t.extensionsHub.extDeleted);
      reload();
    } catch (err) {
      notify(err instanceof Error ? err.message : t.extensionsHub.extDeleteFailed, 'error');
    }
  };

  return (
    <div className="flex flex-col gap-5">
      <Panel
        title={t.extensionsHub.extTitle}
        subtitle={t.extensionsHub.extSub}
        actions={
          <button type="button" className="btn btn-primary" onClick={() => setDrawerOpen(true)}>
            <Plus className="w-3.5 h-3.5" />
            <span>{t.extensionsHub.createExtSub}</span>
          </button>
        }
      >
        <div className="mb-4">
          <KvGrid
            cols={3}
            items={[
              { label: t.extensionsHub.metricTotal, value: fmtNum(metrics.total ?? items.length), numeric: true },
              { label: t.extensionsHub.metricRunning, value: fmtNum(metrics.running), numeric: true },
              { label: t.extensionsHub.metricStopped, value: fmtNum(metrics.stopped), numeric: true },
              { label: t.extensionsHub.metricForwarded, value: fmtNum(metrics.messages_forwarded), numeric: true },
              { label: t.extensionsHub.metricDedup, value: fmtNum(metrics.messages_deduplicated), numeric: true },
              { label: t.extensionsHub.metricErrors, value: fmtNum(metrics.errors), numeric: true },
            ]}
          />
        </div>

        {items.length ? (
          <div className="overflow-x-auto">
            <table className="data-table">
              <thead>
                <tr>
                  <th scope="col">{t.common.name}</th>
                  <th scope="col">{t.extensionsHub.sourceType}</th>
                  <th scope="col">{t.extensionsHub.remoteCol}</th>
                  <th scope="col">{t.extensionsHub.localCol}</th>
                  <th scope="col">{t.common.status}</th>
                  <th scope="col">{t.extensionsHub.extMetricsCol}</th>
                  <th scope="col">{t.common.actions}</th>
                </tr>
              </thead>
              <tbody>
                {items.map((item) => {
                  const st = statusMeta(item.status);
                  return (
                    <tr key={item.spec.name}>
                      <td className="font-mono font-semibold">{item.spec.name}</td>
                      <td className="font-mono">{item.spec.source_type}</td>
                      <td>
                        <div className="font-mono t-sm">{item.spec.remote_endpoint}</div>
                        <div className="font-mono t-sm text-ink-2">{item.spec.remote_topic}</div>
                      </td>
                      <td>
                        <div className="font-mono t-sm">{item.spec.local_topic_prefix || '-'}</div>
                        <div className="t-sm text-ink-2 tabular-nums">QoS {item.spec.qos}</div>
                      </td>
                      <td>
                        <StatusTag label={st.label} tone={st.tone} />
                        {item.last_error ? <div className="t-sm text-danger max-w-[200px] truncate" title={item.last_error}>{item.last_error}</div> : null}
                      </td>
                      <td className="tabular-nums">
                        <div>
                          {fmtNum(item.metrics.messages_forwarded)} / {fmtNum(item.metrics.messages_deduplicated)} / {fmtNum(item.metrics.errors)}
                        </div>
                        <div className="t-sm text-ink-2">{fmtBytes(item.metrics.bytes_forwarded)}</div>
                      </td>
                      <td>
                        <div className="inline-flex items-center gap-1.5">
                          <button type="button" className="btn" disabled={item.status === 'running'} onClick={() => lifecycleAction(item.spec.name, 'start')}>
                            <Play className="w-3.5 h-3.5" />
                            <span>{t.common.start}</span>
                          </button>
                          <button type="button" className="btn btn-subtle" disabled={item.status === 'stopped'} onClick={() => lifecycleAction(item.spec.name, 'stop')}>
                            <Square className="w-3.5 h-3.5" />
                            <span>{t.common.stop}</span>
                          </button>
                          <button type="button" className="btn btn-danger" onClick={() => deleteSub(item.spec.name)}>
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
          <EmptyState title={t.extensionsHub.noExtSubs} description={t.extensionsHub.noExtSubsDesc} />
        )}
      </Panel>

      <Drawer open={drawerOpen} title={t.extensionsHub.createExtSub} subtitle="POST /api/v5/extsub" onClose={() => setDrawerOpen(false)}>
        <div className="flex flex-col gap-3.5">
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <Field label={t.common.name}>
              <input className="font-mono" value={form.name} onChange={(e) => setForm((f) => ({ ...f, name: e.target.value }))} placeholder="kafka-ingest" />
            </Field>
            <Field label={t.extensionsHub.sourceType}>
              <select value={form.source_type} onChange={(e) => setForm((f) => ({ ...f, source_type: e.target.value as ExtSubSpec['source_type'] }))}>
                <option value="mqtt">mqtt</option>
                <option value="kafka">kafka</option>
                <option value="rabbitmq">rabbitmq</option>
                <option value="nats">nats</option>
              </select>
            </Field>
          </div>
          <Field label={t.extensionsHub.remoteEndpoint}>
            <input className="font-mono" value={form.remote_endpoint} onChange={(e) => setForm((f) => ({ ...f, remote_endpoint: e.target.value }))} />
          </Field>
          <Field label={t.extensionsHub.remoteTopic}>
            <input className="font-mono" value={form.remote_topic} onChange={(e) => setForm((f) => ({ ...f, remote_topic: e.target.value }))} />
          </Field>
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <Field label={t.extensionsHub.localPrefix}>
              <input className="font-mono" value={form.local_topic_prefix} onChange={(e) => setForm((f) => ({ ...f, local_topic_prefix: e.target.value }))} />
            </Field>
            <Field label={t.extensionsHub.qos}>
              <select value={String(form.qos)} onChange={(e) => setForm((f) => ({ ...f, qos: Number(e.target.value) }))}>
                <option value="0">0</option>
                <option value="1">1</option>
                <option value="2">2</option>
              </select>
            </Field>
          </div>
          <ToggleSwitch label={t.common.enabled} checked={form.enabled} onChange={(enabled) => setForm((f) => ({ ...f, enabled }))} />
          <div className="flex justify-end gap-2 pt-3 border-t border-line">
            <button type="button" className="btn" onClick={() => setDrawerOpen(false)}>{t.common.cancel}</button>
            <button type="button" className="btn btn-primary" onClick={createSub}>{t.common.create}</button>
          </div>
        </div>
      </Drawer>
    </div>
  );
}
