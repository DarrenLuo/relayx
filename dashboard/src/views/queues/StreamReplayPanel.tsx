import { useEffect, useState } from 'react';
import { api } from '../../lib/api';
import { encPath, fmtNum, fmtTime } from '../../lib/format';
import { useI18n } from '../../lib/i18n';
import type { Paginated, StreamInfo, StreamRecord } from '../../types/api';
import { EmptyState } from '../../components/EmptyState';
import { useToast } from '../../components/Toast';
import { Field, Panel } from '../../components/UiPrimitives';

interface StreamReplayPanelProps {
  streams: StreamInfo[];
  selectedStream: string;
  onSelectStream: (name: string) => void;
}

type CursorMode = 'earliest' | 'latest' | 'offset' | 'timestamp_ms';

export function StreamReplayPanel({
  streams,
  selectedStream,
  onSelectStream,
}: StreamReplayPanelProps) {
  const { t } = useI18n();
  const notify = useToast();
  const [cursorMode, setCursorMode] = useState<CursorMode>('earliest');
  const [cursorVal, setCursorVal] = useState('0');
  const [limit, setLimit] = useState('50');
  const [records, setRecords] = useState<StreamRecord[]>([]);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    if (!selectedStream && streams.length > 0) {
      onSelectStream(streams[0].name);
    }
  }, [streams, selectedStream, onSelectStream]);

  const runReplay = async () => {
    if (!selectedStream) {
      notify(t.queuesStreams.selectStreamFirst, 'error');
      return;
    }
    setBusy(true);
    try {
      const qs = new URLSearchParams();
      qs.set('limit', String(Math.max(1, Number(limit) || 50)));
      if (cursorMode === 'earliest' || cursorMode === 'latest') {
        qs.set('cursor', cursorMode);
      } else if (cursorMode === 'offset') {
        qs.set('offset', String(Math.max(0, Number(cursorVal) || 0)));
      } else {
        qs.set('timestamp_ms', String(Math.max(0, Number(cursorVal) || 0)));
      }
      const res = await api<Paginated<StreamRecord> | { records?: StreamRecord[] }>(
        `/api/v5/streams/${encPath(selectedStream)}/replay?${qs.toString()}`,
      );
      const list = Array.isArray((res as Paginated<StreamRecord>).data)
        ? (res as Paginated<StreamRecord>).data
        : ((res as { records?: StreamRecord[] }).records || []);
      setRecords(list);
      notify(t.queuesStreams.replayedToast.replace('{n}', fmtNum(list.length)).replace('{name}', selectedStream));
    } catch (err) {
      notify(err instanceof Error ? err.message : t.queuesStreams.replayFailed, 'error');
    } finally {
      setBusy(false);
    }
  };

  const needsValue = cursorMode === 'offset' || cursorMode === 'timestamp_ms';

  return (
    <Panel title={t.queuesStreams.replayTitle} subtitle={t.queuesStreams.replaySub}>
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-[1.2fr_150px_1fr_100px_auto] gap-2.5 items-end mb-4">
        <Field label={t.queuesStreams.selectStream}>
          <select value={selectedStream} onChange={(e) => onSelectStream(e.target.value)}>
            {streams.length ? (
              streams.map((s) => (
                <option key={s.name} value={s.name}>
                  $s/{s.name} ({s.topic_filter})
                </option>
              ))
            ) : (
              <option value="">{t.queuesStreams.noStreamsShort}</option>
            )}
          </select>
        </Field>
        <Field label={t.queuesStreams.cursorType}>
          <select value={cursorMode} onChange={(e) => setCursorMode(e.target.value as CursorMode)}>
            <option value="earliest">{t.queuesStreams.cursorEarliest}</option>
            <option value="latest">{t.queuesStreams.cursorLatest}</option>
            <option value="offset">{t.queuesStreams.cursorOffset}</option>
            <option value="timestamp_ms">{t.queuesStreams.cursorTimestamp}</option>
          </select>
        </Field>
        <Field label={t.queuesStreams.cursorValue}>
          <input
            type="number"
            min={0}
            disabled={!needsValue}
            value={cursorVal}
            onChange={(e) => setCursorVal(e.target.value)}
            placeholder={cursorMode === 'timestamp_ms' ? String(Date.now() - 60000) : '0'}
          />
        </Field>
        <Field label={t.queuesStreams.limit}>
          <input type="number" min={1} max={1000} value={limit} onChange={(e) => setLimit(e.target.value)} />
        </Field>
        <button type="button" disabled={busy || !selectedStream} className="btn btn-primary" onClick={runReplay}>
          {t.queuesStreams.runReplay}
        </button>
      </div>

      {records.length ? (
        <div className="overflow-x-auto">
          <table className="data-table">
            <thead>
              <tr>
                <th scope="col">{t.queuesStreams.cursorOffset}</th>
                <th scope="col">{t.queuesStreams.colTime}</th>
                <th scope="col">{t.wsClient.topic}</th>
                <th scope="col">{t.wsClient.qos}</th>
                <th scope="col">{t.wsClient.payload}</th>
              </tr>
            </thead>
            <tbody>
              {records.map((r) => (
                <tr key={`${r.offset}-${r.timestamp_ms}`}>
                  <td className="font-mono tabular-nums">{fmtNum(r.offset)}</td>
                  <td className="tabular-nums">{fmtTime(r.timestamp_ms)}</td>
                  <td className="font-mono">{r.topic}</td>
                  <td className="tabular-nums">{r.qos}</td>
                  <td className="font-mono max-w-[380px] truncate">{r.payload}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : (
        <EmptyState title={t.queuesStreams.noRecords} />
      )}
    </Panel>
  );
}
