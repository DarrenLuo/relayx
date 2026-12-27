import { useState } from 'react';
import { fmtJson } from '../../lib/format';
import { useI18n } from '../../lib/i18n';
import { useToast } from '../../components/Toast';
import { Field, Panel, ToggleSwitch } from '../../components/UiPrimitives';

interface WsPublishPanelProps {
  connected: boolean;
  onPublish: (topic: string, payload: string, qos: 0 | 1 | 2, retain: boolean) => void;
}

export function WsPublishPanel({ connected, onPublish }: WsPublishPanelProps) {
  const { t } = useI18n();
  const notify = useToast();
  const [topic, setTopic] = useState('sensors/room1/temp');
  const [qos, setQos] = useState<'0' | '1' | '2'>('1');
  const [retain, setRetain] = useState(false);
  const [payload, setPayload] = useState('{"temp": 24.8, "unit": "C"}');

  return (
    <Panel
      title={t.wsClient.publish}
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
      <div className="grid grid-cols-1 sm:grid-cols-[1fr_92px] gap-2.5 mb-3">
        <Field label={t.wsClient.topic}>
          <input className="font-mono" value={topic} onChange={(e) => setTopic(e.target.value)} />
        </Field>
        <Field label={t.wsClient.qos}>
          <select value={qos} onChange={(e) => setQos(e.target.value as '0' | '1' | '2')}>
            <option value="0">0</option>
            <option value="1">1</option>
            <option value="2">2</option>
          </select>
        </Field>
      </div>
      <Field label={t.wsClient.payload} className="mb-3">
        <textarea rows={4} value={payload} onChange={(e) => setPayload(e.target.value)} />
      </Field>
      <div className="flex flex-wrap items-center justify-between gap-3">
        <ToggleSwitch label={t.wsClient.retain} checked={retain} onChange={setRetain} />
        <button
          type="button"
          disabled={!connected || !topic.trim()}
          className="btn btn-primary"
          onClick={() => onPublish(topic.trim(), payload, Number(qos) as 0 | 1 | 2, retain)}
        >
          {t.wsClient.send}
        </button>
      </div>
    </Panel>
  );
}
