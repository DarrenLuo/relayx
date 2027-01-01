import { useCallback, useState } from 'react';
import { api, usePoll } from '../lib/api';
import { fmtTime } from '../lib/format';
import { useI18n } from '../lib/i18n';
import type {
  AlarmInfo, AuditEntry, AutoSubRule, Paginated, SlowSubInfo, TopicMetricInfo, TopicRewriteRule,
} from '../types/api';
import { useConfirm } from '../components/ConfirmDialog';
import { EmptyState } from '../components/EmptyState';
import { SegmentedControl } from '../components/SegmentedControl';
import { useToast } from '../components/Toast';
import { Panel, SectionHead, StatusTag } from '../components/UiPrimitives';
import { AuditExportPanel } from './governance/AuditExportPanel';
import { TopicsRoutingPanel } from './governance/TopicsRoutingPanel';

interface GovernanceViewProps {
  pollMs: number;
  refreshSeq: number;
}

export function GovernanceView({ pollMs, refreshSeq }: GovernanceViewProps) {
  const { t } = useI18n();
  const [section, setSection] = useState<'alarms' | 'topics' | 'audit'>('alarms');
  const [alarms, setAlarms] = useState<AlarmInfo[]>([]);
  const [slowSubs, setSlowSubs] = useState<SlowSubInfo[]>([]);
  const [topicMetrics, setTopicMetrics] = useState<TopicMetricInfo[]>([]);
  const [autoSubs, setAutoSubs] = useState<AutoSubRule[]>([]);
  const [rewrites, setRewrites] = useState<TopicRewriteRule[]>([]);
  const [audit, setAudit] = useState<AuditEntry[]>([]);

  const confirm = useConfirm();
  const notify = useToast();

  const load = useCallback(async (signal: AbortSignal) => {
    if (section === 'alarms') {
      const [activeAlarms, slow] = await Promise.all([
        api<Paginated<AlarmInfo>>('/api/v5/alarms', { signal }),
        api<Paginated<SlowSubInfo>>('/api/v5/slow_subscriptions', { signal }),
      ]);
      setAlarms(activeAlarms.data);
      setSlowSubs(slow.data);
    } else if (section === 'topics') {
      const [metrics, subscriptions, rules] = await Promise.all([
        api<Paginated<TopicMetricInfo>>('/api/v5/topic_metrics', { signal }),
        api<Paginated<AutoSubRule>>('/api/v5/auto_subscribe', { signal }),
        api<Paginated<TopicRewriteRule>>('/api/v5/topic_rewrite', { signal }),
      ]);
      setTopicMetrics(metrics.data);
      setAutoSubs(subscriptions.data);
      setRewrites(rules.data);
    } else {
      const entries = await api<Paginated<AuditEntry>>('/api/v5/audit?limit=40', { signal });
      setAudit(entries.data);
    }
  }, [section]);

  const reload = usePoll(load, pollMs, true, `${refreshSeq}:${section}`);

  const runAction = async (fn: () => Promise<unknown>, okMsg?: string) => {
    try {
      await fn();
      if (okMsg) notify(okMsg);
      reload();
    } catch (err) {
      notify(err instanceof Error ? err.message : t.governance.opFail, 'error');
    }
  };

  return (
    <div className="flex flex-col gap-5">
      <SectionHead
        title={t.governance.title}
        subtitle={t.governance.subtitle}
        actions={
          <>
            <SegmentedControl
              ariaLabel={t.governance.viewAria}
              value={section}
              onChange={setSection}
              options={[
                { value: 'alarms', label: t.governance.tabAlarms },
                { value: 'topics', label: t.governance.tabTopics },
                { value: 'audit', label: t.governance.tabAudit },
              ]}
            />
            <button type="button" className="btn" onClick={reload}>
              {t.common.refresh}
            </button>
          </>
        }
      />

      {section === 'alarms' ? (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
          <Panel
            title={t.governance.alarmsTitle}
            subtitle={t.governance.alarmsSub}
            actions={
              <button
                type="button"
                className="btn"
                onClick={async () => {
                  const ok = await confirm({
                    title: t.governance.clearHistoryTitle,
                    message: t.governance.clearHistoryMsg,
                    confirmLabel: t.governance.clearHistory,
                    danger: true,
                  });
                  if (ok) runAction(() => api('/api/v5/alarms', { method: 'DELETE' }), t.governance.historyCleared);
                }}
              >
                {t.governance.clearHistory}
              </button>
            }
          >
            {alarms.length ? (
              <div className="overflow-x-auto">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th scope="col">{t.common.name}</th>
                      <th scope="col">{t.overview.colNode}</th>
                      <th scope="col">{t.common.status}</th>
                      <th scope="col">{t.governance.colMessage}</th>
                      <th scope="col">{t.common.actions}</th>
                    </tr>
                  </thead>
                  <tbody>
                    {alarms.map((a, idx) => (
                      <tr key={`${a.name}-${idx}`}>
                        <td className="font-mono">{a.name}</td>
                        <td className="font-mono">{a.node}</td>
                        <td>
                          <StatusTag
                            label={a.activated ? t.governance.statusActive : t.governance.statusCleared}
                            tone={a.activated ? 'danger' : 'ok'}
                          />
                        </td>
                        <td>{a.message}</td>
                        <td>
                          {a.activated ? (
                            <button
                              type="button"
                              className="btn"
                              onClick={() =>
                                runAction(
                                  () => api('/api/v5/alarms/deactivate', { method: 'POST', body: JSON.stringify({ name: a.name }) }),
                                  t.governance.alarmDeactivated.replace('{name}', a.name),
                                )
                              }
                            >
                              {t.governance.deactivate}
                            </button>
                          ) : (
                            <span className="text-ink-2">-</span>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : (
              <EmptyState title={t.governance.noAlarms} />
            )}
          </Panel>

          <Panel
            title={t.governance.slowTitle}
            subtitle={t.governance.slowSub}
            actions={
              <button
                type="button"
                className="btn"
                onClick={() => runAction(() => api('/api/v5/slow_subscriptions', { method: 'DELETE' }), t.governance.slowCleared)}
              >
                {t.common.clear}
              </button>
            }
          >
            {slowSubs.length ? (
              <div className="overflow-x-auto">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th scope="col">{t.governance.colClientId}</th>
                      <th scope="col">{t.governance.colTopic}</th>
                      <th scope="col">{t.governance.colLatency}</th>
                      <th scope="col">{t.overview.colNode}</th>
                    </tr>
                  </thead>
                  <tbody>
                    {slowSubs.map((s) => (
                      <tr key={`${s.clientid}-${s.topic}`}>
                        <td className="font-mono">{s.clientid}</td>
                        <td className="font-mono">{s.topic}</td>
                        <td className="tabular-nums">{s.timespan_ms ?? s.max_timespan_ms ?? 0} ms</td>
                        <td className="font-mono">{s.node}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : (
              <EmptyState title={t.governance.noSlow} />
            )}
          </Panel>
        </div>
      ) : null}

      {section === 'topics' ? (
        <TopicsRoutingPanel
          topicMetrics={topicMetrics}
          autoSubs={autoSubs}
          rewrites={rewrites}
          runAction={runAction}
        />
      ) : null}

      {section === 'audit' ? (
        <div className="flex flex-col gap-5">
          <AuditExportPanel pollMs={pollMs} refreshSeq={refreshSeq} />
          <Panel title={t.governance.auditTitle} subtitle={t.governance.auditSub}>
            {audit.length ? (
              <div className="overflow-x-auto">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th scope="col">ID</th>
                      <th scope="col">{t.governance.colTime}</th>
                      <th scope="col">{t.governance.colAction}</th>
                      <th scope="col">{t.governance.colTarget}</th>
                      <th scope="col">{t.governance.colResult}</th>
                      <th scope="col">{t.governance.colActor}</th>
                    </tr>
                  </thead>
                  <tbody>
                    {audit.map((a) => (
                      <tr key={a.id}>
                        <td className="font-mono tabular-nums">#{a.id}</td>
                        <td className="tabular-nums">{fmtTime(a.timestamp_ms)}</td>
                        <td className="font-mono">{a.action}</td>
                        <td className="font-mono">{a.target}</td>
                        <td>
                          <StatusTag label={a.result} tone={a.result === 'ok' ? 'ok' : 'danger'} />
                        </td>
                        <td>{a.actor}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : (
              <EmptyState title={t.governance.noAudit} />
            )}
          </Panel>
        </div>
      ) : null}
    </div>
  );
}
