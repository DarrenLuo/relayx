import { useState } from 'react';
import { api } from '../../lib/api';
import { useI18n } from '../../lib/i18n';
import { Drawer } from '../../components/Drawer';
import { useToast } from '../../components/Toast';
import { Field } from '../../components/UiPrimitives';

export function CreateQueueDrawer({
  open,
  onClose,
  onCreated,
}: {
  open: boolean;
  onClose: () => void;
  onCreated: () => void;
}) {
  const { t } = useI18n();
  const [name, setName] = useState('');
  const [topicFilter, setTopicFilter] = useState('orders/#');
  const [strategy, setStrategy] = useState('round_robin');
  const [maxLen, setMaxLen] = useState('10000');
  const [ttlSecs, setTtlSecs] = useState('3600');
  const [maxRetries, setMaxRetries] = useState('3');
  const [dlqTopic, setDlqTopic] = useState('dlq/orders');
  const notify = useToast();

  const submit = async () => {
    try {
      await api('/api/v5/queues', {
        method: 'POST',
        body: JSON.stringify({
          name: name.trim(),
          topic_filter: topicFilter.trim(),
          dispatch_strategy: strategy,
          max_len: Number(maxLen) || 10000,
          ttl_secs: Number(ttlSecs) || 3600,
          max_retries: Number(maxRetries) || 3,
          dlq_topic: dlqTopic.trim() || null,
        }),
      });
      setName('');
      notify(t.queuesStreams.queueCreated);
      onCreated();
      onClose();
    } catch (err) {
      notify(err instanceof Error ? err.message : t.queuesStreams.createQueueFailed, 'error');
    }
  };

  return (
    <Drawer open={open} title={t.queuesStreams.newQueueTitle} subtitle="POST /api/v5/queues" onClose={onClose}>
      <div className="flex flex-col gap-4">
        <Field label={t.queuesStreams.queueName}>
          <input className="font-mono" value={name} onChange={(e) => setName(e.target.value)} placeholder="orders" />
        </Field>
        <Field label={t.wsClient.topicFilter}>
          <input className="font-mono" value={topicFilter} onChange={(e) => setTopicFilter(e.target.value)} />
        </Field>
        <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
          <Field label={t.queuesStreams.dispatchStrategy}>
            <select value={strategy} onChange={(e) => setStrategy(e.target.value)}>
              <option value="round_robin">round_robin</option>
              <option value="least_inflight">least_inflight</option>
            </select>
          </Field>
          <Field label={t.queuesStreams.maxLen}>
            <input type="number" min={1} value={maxLen} onChange={(e) => setMaxLen(e.target.value)} />
          </Field>
          <Field label={t.queuesStreams.ttlSecs}>
            <input type="number" min={1} value={ttlSecs} onChange={(e) => setTtlSecs(e.target.value)} />
          </Field>
          <Field label={t.queuesStreams.maxRetries}>
            <input type="number" min={0} value={maxRetries} onChange={(e) => setMaxRetries(e.target.value)} />
          </Field>
        </div>
        <Field label={t.queuesStreams.dlqOptional}>
          <input className="font-mono" value={dlqTopic} onChange={(e) => setDlqTopic(e.target.value)} placeholder="dlq/orders" />
        </Field>
        <div className="pt-2 border-t border-line">
          <button type="button" className="btn btn-primary" onClick={submit}>
            {t.queuesStreams.createQueue}
          </button>
        </div>
      </div>
    </Drawer>
  );
}

export function CreateStreamDrawer({
  open,
  onClose,
  onCreated,
}: {
  open: boolean;
  onClose: () => void;
  onCreated: () => void;
}) {
  const { t } = useI18n();
  const [name, setName] = useState('');
  const [topicFilter, setTopicFilter] = useState('telemetry/#');
  const [retentionSecs, setRetentionSecs] = useState('86400');
  const [maxBytes, setMaxBytes] = useState('67108864');
  const [maxRecords, setMaxRecords] = useState('100000');
  const notify = useToast();

  const submit = async () => {
    try {
      await api('/api/v5/streams', {
        method: 'POST',
        body: JSON.stringify({
          name: name.trim(),
          topic_filter: topicFilter.trim(),
          retention_secs: Number(retentionSecs) || 86400,
          max_bytes: Number(maxBytes) || 67108864,
          max_records: Number(maxRecords) || 100000,
        }),
      });
      setName('');
      notify(t.queuesStreams.streamCreated);
      onCreated();
      onClose();
    } catch (err) {
      notify(err instanceof Error ? err.message : t.queuesStreams.createStreamFailed, 'error');
    }
  };

  return (
    <Drawer open={open} title={t.queuesStreams.newStreamTitle} subtitle="POST /api/v5/streams" onClose={onClose}>
      <div className="flex flex-col gap-4">
        <Field label={t.queuesStreams.streamName}>
          <input className="font-mono" value={name} onChange={(e) => setName(e.target.value)} placeholder="telemetry" />
        </Field>
        <Field label={t.wsClient.topicFilter}>
          <input className="font-mono" value={topicFilter} onChange={(e) => setTopicFilter(e.target.value)} />
        </Field>
        <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
          <Field label={t.queuesStreams.retentionSecs}>
            <input type="number" min={1} value={retentionSecs} onChange={(e) => setRetentionSecs(e.target.value)} />
          </Field>
          <Field label={t.queuesStreams.maxBytes}>
            <input type="number" min={1024} value={maxBytes} onChange={(e) => setMaxBytes(e.target.value)} />
          </Field>
          <Field label={t.queuesStreams.maxRecords}>
            <input type="number" min={1} value={maxRecords} onChange={(e) => setMaxRecords(e.target.value)} />
          </Field>
        </div>
        <div className="pt-2 border-t border-line">
          <button type="button" className="btn btn-primary" onClick={submit}>
            {t.queuesStreams.createStream}
          </button>
        </div>
      </div>
    </Drawer>
  );
}
