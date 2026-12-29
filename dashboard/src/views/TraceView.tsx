import { useCallback, useEffect, useState } from 'react';
import { api, usePoll } from '../lib/api';
import { encPath, fmtDuration, fmtJson, fmtNum } from '../lib/format';
import { useI18n } from '../lib/i18n';
import type { Paginated, TraceInfo } from '../types/api';
import { useConfirm } from '../components/ConfirmDialog';
import { CopyButton } from '../components/CopyButton';
import { EmptyState } from '../components/EmptyState';
import { useToast } from '../components/Toast';
import { Field, Panel, SectionHead, StatusTag } from '../components/UiPrimitives';

interface TraceViewProps {
  pollMs: number;
  refreshSeq: number;
}

interface SelectedTraceLog {
  name: string;
  status: string;
  count: number;
  body: string;
}

export function TraceView({ pollMs, refreshSeq }: TraceViewProps) {
  const { t } = useI18n();
  const [traces, setTraces] = useState<TraceInfo[]>([]);
  const [now, setNow] = useState(Date.now);
  const [name, setName] = useState('');
  const [filterType, setFilterType] = useState('clientid');
  const [filterVal, setFilterVal] = useState('');
  const [duration, setDuration] = useState('300');
  const [selectedLog, setSelectedLog] = useState<SelectedTraceLog | null>(null);

  const confirm = useConfirm();
  const notify = useToast();

  const load = useCallback(async (signal?: AbortSignal) => {
    const res = await api<Paginated<TraceInfo>>('/api/v5/trace', { signal });
    setTraces(res.data);
    setNow(Date.now());
  }, []);

  const reload = usePoll(load, pollMs, true, refreshSeq);

  const hasCountdown = traces.some((tr) => tr.status === 'running' && tr.expires_at_ms != null && tr.expires_at_ms > now);
  useEffect(() => {
    if (!hasCountdown) return;
    const timer = window.setInterval(() => setNow(Date.now()), 1000);
    return () => window.clearInterval(timer);
  }, [hasCountdown]);

  const statusLabel = (s: string) =>
    s === 'running' ? t.common.running : s === 'stopped' ? t.common.stopped : s;

  const startTrace = async () => {
    try {
      await api('/api/v5/trace', {
        method: 'POST',
        body: JSON.stringify({
          name: name.trim(),
          type: filterType,
          filter: filterVal.trim(),
          duration_secs: Number(duration),
        }),
      });
      setName('');
      notify(t.trace.traceStarted);
      reload();
    } catch (err) {
      notify(err instanceof Error ? err.message : t.governance.opFail, 'error');
    }
  };

  const viewLog = async (traceName: string) => {
    try {
      const res = await api<{ name: string; status: string; data?: unknown[] }>(`/api/v5/trace/${encPath(traceName)}/log`);
      const events = res.data || [];
      setSelectedLog({
        name: res.name,
        status: res.status,
        count: events.length,
        body: fmtJson(events),
      });
    } catch (err) {
      notify(err instanceof Error ? err.message : t.trace.loadLogFail, 'error');
    }
  };

  const stopTrace = async (traceName: string) => {
    try {
      await api(`/api/v5/trace/${encPath(traceName)}/stop`, { method: 'PUT' });
      reload();
    } catch (err) {
      notify(err instanceof Error ? err.message : t.governance.opFail, 'error');
    }
  };

  const deleteTrace = async (traceName: string) => {
    const ok = await confirm({
      title: t.trace.deleteTitle,
      message: t.trace.deleteMsg.replace('{name}', traceName),
      confirmLabel: t.common.delete,
      danger: true,
    });
    if (!ok) return;
    try {
      await api(`/api/v5/trace/${encPath(traceName)}`, { method: 'DELETE' });
      notify(t.trace.traceDeleted);
      reload();
    } catch (err) {
      notify(err instanceof Error ? err.message : t.governance.opFail, 'error');
    }
  };

  const logSubtitle = selectedLog
    ? t.trace.viewerMeta
        .replace('{name}', selectedLog.name)
        .replace('{status}', statusLabel(selectedLog.status))
        .replace('{count}', String(selectedLog.count))
    : t.trace.viewerDefaultSub;
  const logBody = selectedLog ? selectedLog.body : t.trace.noTraceSelected;

  return (
    <div className="flex flex-col gap-5">
      <SectionHead
        title={t.trace.title}
        subtitle={t.trace.subtitle}
        actions={
          <button type="button" className="btn" onClick={reload}>
            {t.common.refresh}
          </button>
        }
      />

      <Panel title={t.trace.sessionsTitle} subtitle={t.trace.sessionsSub}>
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-[1fr_140px_1.4fr_120px_auto] gap-2.5 items-end mb-4">
          <Field label={t.trace.traceName}>
            <input className="font-mono" value={name} onChange={(e) => setName(e.target.value)} placeholder="debug-dev1" />
          </Field>
          <Field label={t.trace.filterType}>
            <select value={filterType} onChange={(e) => setFilterType(e.target.value)}>
              <option value="clientid">clientid</option>
              <option value="topic">topic</option>
              <option value="ip_address">ip_address</option>
            </select>
          </Field>
          <Field label={t.trace.filterValue}>
            <input className="font-mono" value={filterVal} onChange={(e) => setFilterVal(e.target.value)} placeholder={t.trace.filterPlaceholder} />
          </Field>
          <Field label={t.trace.duration}>
            <input type="number" min={1} value={duration} onChange={(e) => setDuration(e.target.value)} />
          </Field>
          <button type="button" className="btn btn-primary" onClick={startTrace}>
            {t.trace.startTrace}
          </button>
        </div>

        {traces.length ? (
          <div className="overflow-x-auto">
            <table className="data-table">
              <thead>
                <tr>
                  <th scope="col">{t.common.name}</th>
                  <th scope="col">{t.common.type}</th>
                  <th scope="col">{t.trace.colFilter}</th>
                  <th scope="col">{t.common.status}</th>
                  <th scope="col">{t.trace.expires}</th>
                  <th scope="col">{t.trace.colEvents}</th>
                  <th scope="col">{t.common.actions}</th>
                </tr>
              </thead>
              <tbody>
                {traces.map((tr) => {
                  const expires = tr.expires_at_ms;
                  const status = expires != null && expires <= now ? 'stopped' : tr.status;
                  const remainingSecs = expires != null ? Math.max(0, Math.ceil((expires - now) / 1000)) : 0;
                  return (
                    <tr key={tr.name}>
                      <td className="font-mono font-semibold whitespace-nowrap">{tr.name}</td>
                      <td className="whitespace-nowrap">{tr.type}</td>
                      <td className="font-mono whitespace-nowrap">{tr.filter}</td>
                      <td className="whitespace-nowrap">
                        <StatusTag label={statusLabel(status)} tone={status === 'running' ? 'ok' : 'warn'} />
                      </td>
                      <td className="tabular-nums whitespace-nowrap">
                        {expires == null ? (
                          <span className="text-ink-3">{t.trace.noExpiry}</span>
                        ) : (
                          <>
                            <span>{new Date(expires).toLocaleString()}</span>
                            {status === 'running' && (
                              <div className={`t-sm font-medium ${remainingSecs <= 15 ? 'text-warn' : 'text-accent'}`}>
                                {t.trace.remaining.replace('{time}', fmtDuration(remainingSecs))}
                              </div>
                            )}
                          </>
                        )}
                      </td>
                      <td className="tabular-nums whitespace-nowrap">{fmtNum(tr.event_count)}</td>
                      <td className="whitespace-nowrap">
                        <div className="inline-flex gap-1.5">
                          <button type="button" className="btn" onClick={() => viewLog(tr.name)}>
                            {t.trace.logBtn}
                          </button>
                          <button type="button" className="btn btn-subtle" disabled={status === 'stopped'} onClick={() => stopTrace(tr.name)}>
                            {t.common.stop}
                          </button>
                          <button type="button" className="btn btn-danger" onClick={() => deleteTrace(tr.name)}>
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
          <EmptyState title={t.trace.noTraces} />
        )}
      </Panel>

      <Panel
        title={t.trace.viewerTitle}
        subtitle={logSubtitle}
        actions={<CopyButton value={logBody} label={t.trace.copyJson} toastMessage={t.trace.logCopied} />}
      >
        <pre className="code-box">{logBody}</pre>
      </Panel>
    </div>
  );
}
