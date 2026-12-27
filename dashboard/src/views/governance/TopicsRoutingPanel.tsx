import { useState } from 'react';
import { api } from '../../lib/api';
import { encPath, fmtNum } from '../../lib/format';
import { useI18n } from '../../lib/i18n';
import type { AutoSubRule, TopicMetricInfo, TopicRewriteRule } from '../../types/api';
import { EmptyState } from '../../components/EmptyState';
import { Field, Panel } from '../../components/UiPrimitives';

interface TopicsRoutingPanelProps {
  topicMetrics: TopicMetricInfo[];
  autoSubs: AutoSubRule[];
  rewrites: TopicRewriteRule[];
  runAction: (fn: () => Promise<unknown>, msg?: string) => void;
}

export function TopicsRoutingPanel({
  topicMetrics,
  autoSubs,
  rewrites,
  runAction,
}: TopicsRoutingPanelProps) {
  const { t } = useI18n();
  const [tmTopic, setTmTopic] = useState('');
  const [asTopic, setAsTopic] = useState('');
  const [asQos, setAsQos] = useState('0');
  const [rwSrc, setRwSrc] = useState('');
  const [rwRe, setRwRe] = useState('');
  const [rwDst, setRwDst] = useState('');

  return (
    <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
      <Panel title={t.governance.topicMetricsTitle} subtitle={t.governance.topicMetricsSub}>
        <div className="grid grid-cols-[1fr_auto] gap-2.5 items-end mb-4">
          <Field label={t.governance.trackTopic}>
            <input className="font-mono" value={tmTopic} onChange={(e) => setTmTopic(e.target.value)} placeholder="sensors/factory1/temp" />
          </Field>
          <button
            type="button"
            className="btn btn-primary"
            onClick={() =>
              runAction(async () => {
                await api('/api/v5/topic_metrics', { method: 'POST', body: JSON.stringify({ topic: tmTopic.trim() }) });
                setTmTopic('');
              }, t.governance.topicTracked)
            }
          >
            {t.governance.trackBtn}
          </button>
        </div>
        {topicMetrics.length ? (
          <div className="overflow-x-auto">
            <table className="data-table">
              <thead>
                <tr>
                  <th scope="col">{t.governance.colTopic}</th>
                  <th scope="col">{t.governance.colIn}</th>
                  <th scope="col">{t.governance.colOut}</th>
                  <th scope="col">{t.overview.dropped}</th>
                  <th scope="col">{t.common.actions}</th>
                </tr>
              </thead>
              <tbody>
                {topicMetrics.map((tm) => (
                  <tr key={tm.topic}>
                    <td className="font-mono">{tm.topic}</td>
                    <td className="tabular-nums">{fmtNum(tm['messages.in.count'] ?? tm.messages_in_count)}</td>
                    <td className="tabular-nums">{fmtNum(tm['messages.out.count'] ?? tm.messages_out_count)}</td>
                    <td className="tabular-nums">{fmtNum(tm['messages.dropped.count'] ?? tm.messages_dropped_count)}</td>
                    <td>
                      <button
                        type="button"
                        className="btn btn-danger"
                        onClick={() => runAction(() => api(`/api/v5/topic_metrics/${encPath(tm.topic)}`, { method: 'DELETE' }))}
                      >
                        {t.common.delete}
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <EmptyState title={t.governance.noTrackedTopics} />
        )}
      </Panel>

      <Panel title={t.governance.autoRewriteTitle} subtitle={t.governance.autoRewriteSub}>
        <div className="grid grid-cols-[1fr_88px_auto] gap-2.5 items-end mb-3">
          <Field label={t.governance.autoSubTopic}>
            <input className="font-mono" value={asTopic} onChange={(e) => setAsTopic(e.target.value)} placeholder="cmd/${clientid}/#" />
          </Field>
          <Field label="QoS">
            <select value={asQos} onChange={(e) => setAsQos(e.target.value)}>
              <option value="0">0</option>
              <option value="1">1</option>
              <option value="2">2</option>
            </select>
          </Field>
          <button
            type="button"
            className="btn btn-primary"
            onClick={() =>
              runAction(async () => {
                await api('/api/v5/auto_subscribe', { method: 'POST', body: JSON.stringify({ topic: asTopic.trim(), qos: Number(asQos) }) });
                setAsTopic('');
              })
            }
          >
            {t.governance.addSub}
          </button>
        </div>
        <div className="overflow-x-auto mb-5">
          <table className="data-table">
            <thead>
              <tr>
                <th scope="col">{t.governance.autoSubTopic}</th>
                <th scope="col">QoS</th>
                <th scope="col">{t.common.actions}</th>
              </tr>
            </thead>
            <tbody>
              {autoSubs.length ? (
                autoSubs.map((r) => (
                  <tr key={r.topic}>
                    <td className="font-mono">{r.topic}</td>
                    <td className="tabular-nums">{r.qos}</td>
                    <td>
                      <button
                        type="button"
                        className="btn btn-danger"
                        onClick={() => runAction(() => api(`/api/v5/auto_subscribe/${encPath(r.topic)}`, { method: 'DELETE' }))}
                      >
                        {t.common.delete}
                      </button>
                    </td>
                  </tr>
                ))
              ) : (
                <tr><td colSpan={3} className="text-ink-2 py-4">{t.governance.noAutoSubs}</td></tr>
              )}
            </tbody>
          </table>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-[1fr_1fr_1fr_auto] gap-2.5 items-end mb-3 pt-4 border-t border-line">
          <Field label={t.governance.source}>
            <input className="font-mono" value={rwSrc} onChange={(e) => setRwSrc(e.target.value)} placeholder="x/#" />
          </Field>
          <Field label={t.governance.regex}>
            <input className="font-mono" value={rwRe} onChange={(e) => setRwRe(e.target.value)} placeholder="^x/(.+)$" />
          </Field>
          <Field label={t.governance.dest}>
            <input className="font-mono" value={rwDst} onChange={(e) => setRwDst(e.target.value)} placeholder="y/$1" />
          </Field>
          <button
            type="button"
            className="btn"
            onClick={() =>
              runAction(async () => {
                await api('/api/v5/topic_rewrite', {
                  method: 'POST',
                  body: JSON.stringify({ action: 'all', source_topic: rwSrc.trim(), re: rwRe.trim(), dest_topic: rwDst.trim() }),
                });
                setRwSrc('');
                setRwRe('');
                setRwDst('');
              })
            }
          >
            {t.governance.addRewrite}
          </button>
        </div>
        <div className="overflow-x-auto">
          <table className="data-table">
            <thead>
              <tr>
                <th scope="col">{t.governance.source}</th>
                <th scope="col">{t.governance.regex}</th>
                <th scope="col">{t.governance.destination}</th>
                <th scope="col">{t.common.actions}</th>
              </tr>
            </thead>
            <tbody>
              {rewrites.length ? (
                rewrites.map((r, i) => (
                  <tr key={`${r.source_topic}-${i}`}>
                    <td className="font-mono">{r.source_topic}</td>
                    <td className="font-mono">{r.re}</td>
                    <td className="font-mono">{r.dest_topic}</td>
                    <td>
                      <button
                        type="button"
                        className="btn btn-danger"
                        onClick={() => runAction(() => api(`/api/v5/topic_rewrite/${i}`, { method: 'DELETE' }))}
                      >
                        {t.common.delete}
                      </button>
                    </td>
                  </tr>
                ))
              ) : (
                <tr><td colSpan={4} className="text-ink-2 py-4">{t.governance.noRewrites}</td></tr>
              )}
            </tbody>
          </table>
        </div>
      </Panel>
    </div>
  );
}
