import { useCallback, useState } from 'react';
import { api, usePoll } from '../lib/api';
import { encPath } from '../lib/format';
import { useI18n } from '../lib/i18n';
import type { DelayedMessage, Paginated, RetainedMessage } from '../types/api';
import { useConfirm } from '../components/ConfirmDialog';
import { CopyButton } from '../components/CopyButton';
import { EmptyState } from '../components/EmptyState';
import { useToast } from '../components/Toast';
import { Field, Panel, SectionHead } from '../components/UiPrimitives';

interface RetainedDelayedViewProps {
  pollMs: number;
  refreshSeq: number;
}

export function RetainedDelayedView({ pollMs, refreshSeq }: RetainedDelayedViewProps) {
  const { t } = useI18n();
  const [retained, setRetained] = useState<RetainedMessage[]>([]);
  const [delayed, setDelayed] = useState<DelayedMessage[]>([]);
  const [delTopic, setDelTopic] = useState('');
  const [delPayload, setDelPayload] = useState('');
  const [delSecs, setDelSecs] = useState('30');
  const confirm = useConfirm();
  const notify = useToast();

  const load = useCallback(async (signal?: AbortSignal) => {
    const [retRes, delRes] = await Promise.all([
      api<Paginated<RetainedMessage>>('/api/v5/retainer/messages', { signal }),
      api<Paginated<DelayedMessage>>('/api/v5/delayed/messages', { signal }),
    ]);
    setRetained(retRes.data || []);
    setDelayed(delRes.data || []);
  }, []);

  const reload = usePoll(load, pollMs, true, refreshSeq);

  const deleteRetained = async (topic: string) => {
    const ok = await confirm({
      title: t.retained.delRetTitle,
      message: t.retained.delRetMsg.replace('{topic}', topic),
      confirmLabel: t.common.delete,
      danger: true,
    });
    if (!ok) return;
    try {
      await api(`/api/v5/retainer/messages/${encPath(topic)}`, { method: 'DELETE' });
      notify(t.retained.retDeleted);
      reload();
    } catch (err) {
      notify(err instanceof Error ? err.message : t.queuesStreams.deleteFailed, 'error');
    }
  };

  const scheduleDelayed = async () => {
    try {
      await api('/api/v5/delayed/messages', {
        method: 'POST',
        body: JSON.stringify({
          topic: delTopic.trim(),
          payload: delPayload,
          qos: 0,
          delay_interval: Number(delSecs),
        }),
      });
      setDelTopic('');
      setDelPayload('');
      notify(t.retained.scheduled);
      reload();
    } catch (err) {
      notify(err instanceof Error ? err.message : t.retained.scheduleFailed, 'error');
    }
  };

  const cancelDelayed = async (msg: DelayedMessage) => {
    const ok = await confirm({
      title: t.retained.cancelDelTitle,
      message: t.retained.cancelDelMsg.replace('{topic}', msg.topic),
      confirmLabel: t.retained.cancelDelivery,
      danger: true,
    });
    if (!ok) return;
    try {
      await api(`/api/v5/delayed/messages/${encPath(msg.id || msg.topic)}`, { method: 'DELETE' });
      notify(t.retained.delCancelled);
      reload();
    } catch (err) {
      notify(err instanceof Error ? err.message : t.retained.cancelFailed, 'error');
    }
  };

  return (
    <div>
      <SectionHead
        title={t.retained.title}
        subtitle={t.retained.subtitle}
        actions={
          <button type="button" className="btn" onClick={reload}>
            {t.common.refresh}
          </button>
        }
      />

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <Panel title={t.retained.retTitle} subtitle="GET /api/v5/retainer/messages">
          {retained.length ? (
            <div className="overflow-x-auto">
              <table className="data-table">
                <thead>
                  <tr>
                    <th scope="col">{t.wsClient.topic}</th>
                    <th scope="col">{t.wsClient.qos}</th>
                    <th scope="col">{t.wsClient.payload}</th>
                    <th scope="col">{t.common.actions}</th>
                  </tr>
                </thead>
                <tbody>
                  {retained.map((m) => (
                    <tr key={m.topic}>
                      <td className="font-mono">{m.topic}</td>
                      <td className="tabular-nums">{m.qos}</td>
                      <td className="font-mono">{String(m.payload ?? '').slice(0, 60)}</td>
                      <td>
                        <div className="inline-flex gap-1.5">
                          <CopyButton value={m.topic} label={t.common.copy} toastMessage={t.clients.topicCopied} />
                          <button type="button" className="btn btn-danger" onClick={() => deleteRetained(m.topic)}>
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
            <EmptyState title={t.retained.noRetained} />
          )}
        </Panel>

        <Panel title={t.retained.delTitle} subtitle="POST /api/v5/delayed/messages">
          <div className="grid grid-cols-1 sm:grid-cols-[1fr_1fr_92px_auto] gap-2.5 items-end mb-4">
            <Field label={t.wsClient.topic}>
              <input className="font-mono" value={delTopic} onChange={(e) => setDelTopic(e.target.value)} placeholder="alerts/delayed" />
            </Field>
            <Field label={t.wsClient.payload}>
              <input value={delPayload} onChange={(e) => setDelPayload(e.target.value)} placeholder={t.retained.payloadPlaceholder} />
            </Field>
            <Field label={t.retained.delaySecs}>
              <input type="number" min={1} value={delSecs} onChange={(e) => setDelSecs(e.target.value)} />
            </Field>
            <button type="button" className="btn btn-primary" onClick={scheduleDelayed}>
              {t.retained.scheduleBtn}
            </button>
          </div>

          {delayed.length ? (
            <div className="overflow-x-auto">
              <table className="data-table">
                <thead>
                  <tr>
                    <th scope="col">{t.wsClient.topic}</th>
                    <th scope="col">{t.wsClient.qos}</th>
                    <th scope="col">{t.retained.remaining}</th>
                    <th scope="col">{t.wsClient.payload}</th>
                    <th scope="col">{t.common.actions}</th>
                  </tr>
                </thead>
                <tbody>
                  {delayed.map((m) => (
                    <tr key={m.id || m.topic}>
                      <td className="font-mono">{m.topic}</td>
                      <td className="tabular-nums">{m.qos}</td>
                      <td className="tabular-nums">{m.delayed_remaining ?? m.delay_interval ?? 0}s</td>
                      <td className="font-mono">{String(m.payload ?? '').slice(0, 48)}</td>
                      <td>
                        <button type="button" className="btn btn-danger" onClick={() => cancelDelayed(m)}>
                          {t.common.cancel}
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : (
            <EmptyState title={t.retained.noDelayed} />
          )}
        </Panel>
      </div>
    </div>
  );
}
