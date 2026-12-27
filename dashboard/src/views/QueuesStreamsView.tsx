import { useCallback, useState } from 'react';
import { api, usePoll } from '../lib/api';
import { encPath, fmtBytes, fmtDuration, fmtNum } from '../lib/format';
import { useI18n } from '../lib/i18n';
import type { Paginated, QueueInfo, StreamInfo } from '../types/api';
import { useConfirm } from '../components/ConfirmDialog';
import { EmptyState } from '../components/EmptyState';
import { SegmentedControl } from '../components/SegmentedControl';
import { useToast } from '../components/Toast';
import { Panel, SectionHead } from '../components/UiPrimitives';
import { CreateQueueDrawer, CreateStreamDrawer } from './queues/QueueStreamDrawers';
import { StreamReplayPanel } from './queues/StreamReplayPanel';

interface QueuesStreamsViewProps {
  pollMs: number;
  refreshSeq: number;
}

export function QueuesStreamsView({ pollMs, refreshSeq }: QueuesStreamsViewProps) {
  const { t } = useI18n();
  const [subTab, setSubTab] = useState<'queues' | 'streams'>('queues');
  const [queues, setQueues] = useState<QueueInfo[]>([]);
  const [streams, setStreams] = useState<StreamInfo[]>([]);
  const [replayStream, setReplayStream] = useState('');
  const [qDrawer, setQDrawer] = useState(false);
  const [sDrawer, setSDrawer] = useState(false);

  const confirm = useConfirm();
  const notify = useToast();

  const load = useCallback(async (signal?: AbortSignal) => {
    const [qRes, sRes] = await Promise.all([
      api<Paginated<QueueInfo>>('/api/v5/queues', { signal }).catch(() => ({ data: [] })),
      api<Paginated<StreamInfo>>('/api/v5/streams', { signal }).catch(() => ({ data: [] })),
    ]);
    setQueues(qRes.data || []);
    setStreams(sRes.data || []);
  }, []);

  const reload = usePoll(load, pollMs, true, refreshSeq);

  const deleteQueue = async (name: string) => {
    const ok = await confirm({
      title: t.queuesStreams.delQueueTitle,
      message: t.queuesStreams.delQueueMsg.replace('{name}', name),
      confirmLabel: t.common.delete,
      danger: true,
    });
    if (!ok) return;
    try {
      await api(`/api/v5/queues/${encPath(name)}`, { method: 'DELETE' });
      notify(t.queuesStreams.queueDeleted.replace('{name}', name));
      reload();
    } catch (err) {
      notify(err instanceof Error ? err.message : t.queuesStreams.deleteFailed, 'error');
    }
  };

  const deleteStream = async (name: string) => {
    const ok = await confirm({
      title: t.queuesStreams.delStreamTitle,
      message: t.queuesStreams.delStreamMsg.replace('{name}', name),
      confirmLabel: t.common.delete,
      danger: true,
    });
    if (!ok) return;
    try {
      await api(`/api/v5/streams/${encPath(name)}`, { method: 'DELETE' });
      notify(t.queuesStreams.streamDeleted.replace('{name}', name));
      reload();
    } catch (err) {
      notify(err instanceof Error ? err.message : t.queuesStreams.deleteFailed, 'error');
    }
  };

  return (
    <div className="flex flex-col gap-5">
      <SectionHead
        title={t.queuesStreams.title}
        subtitle={t.queuesStreams.subtitle}
        actions={
          <>
            <SegmentedControl
              ariaLabel={t.queuesStreams.tabsAria}
              value={subTab}
              onChange={setSubTab}
              options={[
                { value: 'queues', label: t.queuesStreams.queuesTab },
                { value: 'streams', label: t.queuesStreams.streamsTab },
              ]}
            />
            <button type="button" className="btn" onClick={reload}>
              {t.common.refresh}
            </button>
            <button
              type="button"
              className="btn btn-primary"
              onClick={() => (subTab === 'queues' ? setQDrawer(true) : setSDrawer(true))}
            >
              {subTab === 'queues' ? t.queuesStreams.newQueue : t.queuesStreams.newStream}
            </button>
          </>
        }
      />

      {subTab === 'queues' ? (
        <Panel title={t.queuesStreams.queuesPanelTitle} subtitle="GET / POST / DELETE /api/v5/queues">
          {queues.length ? (
            <div className="overflow-x-auto">
              <table className="data-table">
                <thead>
                  <tr>
                    <th scope="col">{t.queuesStreams.colQueue}</th>
                    <th scope="col">{t.wsClient.topicFilter}</th>
                    <th scope="col">{t.queuesStreams.colStrategy}</th>
                    <th scope="col">{t.queuesStreams.colLimits}</th>
                    <th scope="col">{t.queuesStreams.colDlq}</th>
                    <th scope="col">{t.queuesStreams.colDepth}</th>
                    <th scope="col">{t.common.actions}</th>
                  </tr>
                </thead>
                <tbody>
                  {queues.map((q) => (
                    <tr key={q.name}>
                      <td className="font-mono font-semibold">$q/{q.name}</td>
                      <td className="font-mono">{q.topic_filter}</td>
                      <td className="font-mono">{q.dispatch_strategy}</td>
                      <td className="tabular-nums">
                        {fmtNum(q.max_len)} / {fmtDuration(q.ttl_secs)} / {q.max_retries}
                      </td>
                      <td className="font-mono">{q.dlq_topic || '-'}</td>
                      <td className="tabular-nums">
                        {fmtNum(q.metrics?.depth)} / {fmtNum(q.metrics?.acked)} / {fmtNum(q.metrics?.dlq_count)}
                      </td>
                      <td>
                        <button type="button" className="btn btn-danger" onClick={() => deleteQueue(q.name)}>
                          {t.common.delete}
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : (
            <EmptyState title={t.queuesStreams.noQueues} />
          )}
        </Panel>
      ) : (
        <>
          <Panel title={t.queuesStreams.streamsPanelTitle} subtitle="GET / POST / DELETE /api/v5/streams">
            {streams.length ? (
              <div className="overflow-x-auto">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th scope="col">{t.queuesStreams.colStream}</th>
                      <th scope="col">{t.wsClient.topicFilter}</th>
                      <th scope="col">{t.queuesStreams.colRetention}</th>
                      <th scope="col">{t.queuesStreams.colCapacity}</th>
                      <th scope="col">{t.queuesStreams.colOffsets}</th>
                      <th scope="col">{t.queuesStreams.colRecords}</th>
                      <th scope="col">{t.common.actions}</th>
                    </tr>
                  </thead>
                  <tbody>
                    {streams.map((s) => (
                      <tr key={s.name}>
                        <td className="font-mono font-semibold">$s/{s.name}</td>
                        <td className="font-mono">{s.topic_filter}</td>
                        <td className="tabular-nums">{fmtDuration(s.retention_secs)}</td>
                        <td className="tabular-nums">
                          {fmtNum(s.max_records)} / {fmtBytes(s.max_bytes)}
                        </td>
                        <td className="font-mono tabular-nums">
                          {fmtNum(s.metrics?.earliest_offset)}..{fmtNum(s.metrics?.latest_offset)}
                        </td>
                        <td className="tabular-nums">
                          {fmtNum(s.metrics?.record_count ?? s.metrics?.appended)} / {fmtBytes(s.metrics?.total_bytes)}
                        </td>
                        <td>
                          <div className="inline-flex gap-1.5">
                            <button type="button" className="btn" onClick={() => setReplayStream(s.name)}>
                              {t.queuesStreams.replayBtn}
                            </button>
                            <button type="button" className="btn btn-danger" onClick={() => deleteStream(s.name)}>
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
              <EmptyState title={t.queuesStreams.noStreams} />
            )}
          </Panel>

          <StreamReplayPanel
            streams={streams}
            selectedStream={replayStream}
            onSelectStream={setReplayStream}
          />
        </>
      )}

      <CreateQueueDrawer open={qDrawer} onClose={() => setQDrawer(false)} onCreated={reload} />
      <CreateStreamDrawer open={sDrawer} onClose={() => setSDrawer(false)} onCreated={reload} />
    </div>
  );
}
