import { useMemo, useState } from 'react';
import { AlertTriangle, CheckCircle2 } from 'lucide-react';
import { api } from '../lib/api';
import { fmtBytes, fmtJson, fmtNum } from '../lib/format';
import { useI18n } from '../lib/i18n';
import { useToast } from '../components/Toast';
import { Field, Panel, SectionHead } from '../components/UiPrimitives';

const DEFAULT_BULK = JSON.stringify(
  [
    { topic: 'iot/dev1/telemetry', payload: '{"v":1}', qos: 0, retain: false },
    { topic: 'iot/dev2/telemetry', payload: '{"v":2}', qos: 1, retain: true },
  ],
  null,
  2,
);

interface BulkResult {
  published: number;
  failed: number;
  results: { status: string; topic: string; reason?: string }[];
}

export function PublishView() {
  const { t } = useI18n();
  const notify = useToast();
  const [topic, setTopic] = useState('sensors/room1/temp');
  const [qos, setQos] = useState('1');
  const [retain, setRetain] = useState('false');
  const [payload, setPayload] = useState('{"temp": 42.5, "unit": "C", "source": "dashboard"}');
  const [singleOut, setSingleOut] = useState<string | null>(null);

  const [bulkJson, setBulkJson] = useState(DEFAULT_BULK);
  const [bulkOut, setBulkOut] = useState<BulkResult | null>(null);
  const summarize = (res: BulkResult) => t.publish.bulkPublished
    .replace('{n}', fmtNum(res.published)).replace('{failed}', fmtNum(res.failed));

  const preview = useMemo(() => {
    const size = fmtBytes(new TextEncoder().encode(payload).length);
    try {
      return { meta: t.publish.validJson.replace('{size}', size), body: fmtJson(JSON.parse(payload)) };
    } catch {
      return { meta: t.publish.plainText.replace('{size}', size), body: payload || t.publish.emptyPayload };
    }
  }, [payload, t.publish.emptyPayload, t.publish.plainText, t.publish.validJson]);

  const bulkStatus = useMemo(() => {
    try {
      const parsed: unknown = JSON.parse(bulkJson);
      const count = Array.isArray(parsed)
        ? parsed.length
        : Array.isArray((parsed as { messages?: unknown[] })?.messages)
          ? (parsed as { messages: unknown[] }).messages.length
          : 0;
      return t.publish.bulkQueued.replace('{n}', fmtNum(count));
    } catch {
      return t.publish.invalidJsonArray;
    }
  }, [bulkJson, t.publish.bulkQueued, t.publish.invalidJsonArray]);

  const publishSingle = async () => {
    try {
      const res = await api('/api/v5/publish', {
        method: 'POST',
        body: JSON.stringify({
          topic: topic.trim(),
          payload,
          qos: Number(qos),
          retain: retain === 'true',
        }),
      });
      setSingleOut(fmtJson(res));
      notify(t.publish.published);
    } catch (err) {
      notify(err instanceof Error ? err.message : t.publish.publishFailed, 'error');
    }
  };

  const publishBulk = async () => {
    setBulkOut(null);
    try {
      const parsed: unknown = JSON.parse(bulkJson);
      const res = await api<BulkResult>('/api/v5/publish/bulk', {
        method: 'POST',
        body: JSON.stringify(parsed),
      });
      setBulkOut(res);
      notify(summarize(res), res.failed ? 'error' : 'info');
    } catch (err) {
      notify(err instanceof Error ? err.message : t.publish.bulkFailed, 'error');
    }
  };

  return (
    <div>
      <SectionHead
        title={t.publish.title}
        subtitle={t.publish.subtitle}
      />

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <Panel
          title={t.publish.singleTitle}
          subtitle="POST /api/v5/publish"
          actions={
            <button
              type="button"
              className="btn"
              onClick={() => {
                try {
                  setPayload(fmtJson(JSON.parse(payload)));
                } catch {
                  notify(t.publish.invalidJson, 'error');
                }
              }}
            >
              {t.wsClient.formatJson}
            </button>
          }
        >
          <div className="grid grid-cols-1 sm:grid-cols-[1fr_108px_108px] gap-2.5 mb-3">
            <Field label={t.wsClient.topic}>
              <input className="font-mono" value={topic} onChange={(e) => setTopic(e.target.value)} />
            </Field>
            <Field label={t.wsClient.qos}>
              <select value={qos} onChange={(e) => setQos(e.target.value)}>
                <option value="0">QoS 0</option>
                <option value="1">QoS 1</option>
                <option value="2">QoS 2</option>
              </select>
            </Field>
            <Field label={t.wsClient.retain}>
              <select value={retain} onChange={(e) => setRetain(e.target.value)}>
                <option value="false">{t.common.no}</option>
                <option value="true">{t.common.yes}</option>
              </select>
            </Field>
          </div>

          <Field label={t.wsClient.payload} className="mb-3">
            <textarea rows={5} value={payload} onChange={(e) => setPayload(e.target.value)} />
          </Field>

          <div className="flex items-center justify-between gap-3 mb-3">
            <button type="button" className="btn btn-primary" onClick={publishSingle}>
              {t.wsClient.publish}
            </button>
            <span className="t-sm text-ink-2 tabular-nums">{preview.meta}</span>
          </div>

          <div className="flex flex-col gap-3">
            <Field label={t.publish.preview}>
              <pre className="code-box">{preview.body}</pre>
            </Field>
            <Field label={t.publish.response}>
              <pre className="code-box">{singleOut ?? t.publish.singleReady}</pre>
            </Field>
          </div>
        </Panel>

        <Panel
          title={t.publish.bulkTitle}
          subtitle="POST /api/v5/publish/bulk"
          actions={<span className="t-sm text-ink-2 tabular-nums">{bulkStatus}</span>}
        >
          <Field label={t.publish.bulkInput} className="mb-3">
            <textarea rows={10} value={bulkJson} onChange={(e) => setBulkJson(e.target.value)} />
          </Field>
          <div className="mb-3">
            <button type="button" className="btn btn-primary" onClick={publishBulk}>
              {t.publish.publishBatch}
            </button>
          </div>
          {bulkOut && (
            <div
              role={bulkOut.failed ? 'alert' : 'status'}
              className={[bulkOut.failed ? 'callout-danger' : 'callout-ok', 't-sm mb-3 flex flex-col gap-1.5 break-words'].join(' ')}
            >
              <div className="flex items-start gap-2 font-semibold">
                {bulkOut.failed ? (
                  <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" aria-hidden="true" />
                ) : (
                  <CheckCircle2 className="w-4 h-4 shrink-0 mt-0.5" aria-hidden="true" />
                )}
                <span>{summarize(bulkOut)}</span>
              </div>
              {bulkOut.failed > 0 && (
                <ul className="list-disc pl-6 space-y-1 max-h-40 overflow-y-auto">
                  {bulkOut.results.map((item, index) => item.status === 'error' && (
                    <li key={index}>
                      <span className="font-mono font-semibold">#{index + 1}</span>{' '}
                      <code className="font-mono">{item.topic}</code>: {item.reason}
                    </li>
                  ))}
                </ul>
              )}
            </div>
          )}
          <Field label={t.publish.batchResponse}>
            <pre className="code-box">{bulkOut ? fmtJson(bulkOut) : t.publish.bulkReady}</pre>
          </Field>
        </Panel>
      </div>
    </div>
  );
}
