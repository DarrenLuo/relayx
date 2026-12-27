import { useState } from 'react';
import { api } from '../../lib/api';
import { fmtJson } from '../../lib/format';
import { useI18n } from '../../lib/i18n';
import { Drawer } from '../../components/Drawer';
import { useToast } from '../../components/Toast';
import { Field } from '../../components/UiPrimitives';

export function BridgeCreateDrawer({
  open,
  onClose,
  onCreated,
}: {
  open: boolean;
  onClose: () => void;
  onCreated: () => void;
}) {
  const { t } = useI18n();
  const [brType, setBrType] = useState('webhook');
  const [brName, setBrName] = useState('');
  const [brUrl, setBrUrl] = useState('');
  const [brExtra, setBrExtra] = useState('{}');
  const notify = useToast();

  const bridgeTypes: [string, string][] = [
    ['webhook', 'Webhook (HTTP)'],
    ['mqtt', t.bridges.btMqtt],
    ['kafka', t.bridges.btKafka],
    ['kafka_source', t.bridges.btKafkaSrc],
    ['rabbitmq', t.bridges.btRabbit],
    ['rabbitmq_source', t.bridges.btRabbitSrc],
    ['redis', 'Redis'],
    ['mysql', 'MySQL'],
    ['elasticsearch', 'Elasticsearch'],
    ['tdengine', 'TDengine'],
    ['nats', 'NATS'],
    ['clickhouse', 'ClickHouse'],
    ['influxdb', 'InfluxDB'],
    ['s3', t.bridges.btS3],
    ['s3_aggregator', t.bridges.btS3Agg],
  ];

  const submit = async () => {
    try {
      const extra = brExtra.trim() ? (JSON.parse(brExtra) as Record<string, unknown>) : {};
      const config: Record<string, unknown> = { ...extra };
      if (brUrl.trim()) config.url = brUrl.trim();
      await api('/api/v5/bridges', {
        method: 'POST',
        body: JSON.stringify({ id: '', type: brType, name: brName.trim(), enable: true, config }),
      });
      setBrName('');
      setBrUrl('');
      setBrExtra('{}');
      notify(t.bridges.bridgeCreated);
      onCreated();
      onClose();
    } catch (err) {
      notify(err instanceof Error ? err.message : t.bridges.bridgeCreateFailed, 'error');
    }
  };

  return (
    <Drawer
      open={open}
      title={t.bridges.newBridgeTitle}
      subtitle={t.bridges.newBridgeSub}
      onClose={onClose}
    >
      <div className="flex flex-col gap-4">
        <Field label={t.bridges.bridgeType}>
          <select value={brType} onChange={(e) => setBrType(e.target.value)}>
            {bridgeTypes.map(([val, label]) => (
              <option key={val} value={val}>{label}</option>
            ))}
          </select>
        </Field>
        <Field label={t.bridges.bridgeName}>
          <input value={brName} onChange={(e) => setBrName(e.target.value)} placeholder="telemetry-sink" />
        </Field>
        <Field label={t.bridges.endpointUrl}>
          <input className="font-mono" value={brUrl} onChange={(e) => setBrUrl(e.target.value)} placeholder="http://127.0.0.1:9000/ingest" />
        </Field>
        <Field label={t.bridges.extraOpts}>
          <textarea rows={5} value={brExtra} onChange={(e) => setBrExtra(e.target.value)} />
        </Field>
        <div className="pt-2 border-t border-line">
          <button type="button" className="btn btn-primary" onClick={submit}>
            {t.bridges.createBridge}
          </button>
        </div>
      </div>
    </Drawer>
  );
}

export function SchemaValidateDrawer({
  schemaName,
  onClose,
}: {
  schemaName: string | null;
  onClose: () => void;
}) {
  const { t } = useI18n();
  const [payload, setPayload] = useState('{"temp": 24.5, "device_id": "dev-01"}');
  const [out, setOut] = useState<string | null>(null);
  const notify = useToast();

  const validate = async () => {
    if (!schemaName) return;
    try {
      let body: unknown = payload;
      try {
        body = JSON.parse(payload);
      } catch {
        // Validate raw payload text when not JSON
      }
      const res = await api<{ valid?: boolean }>('/api/v5/schemas/validate', {
        method: 'POST',
        body: JSON.stringify({ schema_name: schemaName, payload: body }),
      });
      setOut(fmtJson(res));
      notify(res.valid ? t.bridges.payloadValid : t.bridges.validateFailed, res.valid ? 'info' : 'error');
    } catch (err) {
      notify(err instanceof Error ? err.message : t.bridges.validateFailed, 'error');
    }
  };

  return (
    <Drawer
      open={schemaName !== null}
      title={schemaName ? t.bridges.validateTitle.replace('{name}', schemaName) : t.bridges.validate}
      subtitle="POST /api/v5/schemas/validate"
      onClose={onClose}
    >
      <div className="flex flex-col gap-4">
        <Field label={t.bridges.samplePayload}>
          <textarea rows={5} value={payload} onChange={(e) => setPayload(e.target.value)} />
        </Field>
        <div>
          <button type="button" className="btn btn-primary" onClick={validate}>
            {t.bridges.validateBtn}
          </button>
        </div>
        <pre className="code-box">{out ?? t.bridges.validateIdle}</pre>
      </div>
    </Drawer>
  );
}
