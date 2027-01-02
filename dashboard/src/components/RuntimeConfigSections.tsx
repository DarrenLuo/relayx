import { useState } from 'react';
import { fmtBytes } from '../lib/format';
import { useI18n } from '../lib/i18n';
import { STARTUP_KEYS, type RuntimeConfigModel } from '../lib/configDiff';
import type { LocaleDict } from '../locales/en';
import { Field, KvGrid, ToggleSwitch } from './UiPrimitives';

interface SectionProps {
  draft: RuntimeConfigModel;
  onChange: (next: RuntimeConfigModel) => void;
}

type NumericBrokerKey =
  | 'max_packet_size' | 'receive_maximum' | 'max_inflight' | 'max_mqueue_len'
  | 'topic_alias_maximum' | 'keepalive_multiplier' | 'retry_interval_secs'
  | 'handshake_timeout_secs' | 'graceful_shutdown_timeout_secs'
  | 'channel_capacity';

const MQTT_NUM_FIELDS: Array<{
  key: NumericBrokerKey;
  labelKey: keyof LocaleDict['configs'];
  withBytes?: boolean;
  min?: number;
  max?: number;
  step?: string;
}> = [
  { key: 'max_packet_size', labelKey: 'maxPacketSize', withBytes: true, min: 256 },
  { key: 'receive_maximum', labelKey: 'receiveMax', min: 1, max: 65535 },
  { key: 'max_inflight', labelKey: 'maxInflight', min: 1, max: 65535 },
  { key: 'max_mqueue_len', labelKey: 'maxMqueueLen', min: 1 },
  { key: 'topic_alias_maximum', labelKey: 'topicAliasMax', min: 0, max: 65535 },
  { key: 'keepalive_multiplier', labelKey: 'keepaliveMul', min: 1, step: '0.1' },
  { key: 'retry_interval_secs', labelKey: 'retryInterval', min: 1 },
  { key: 'handshake_timeout_secs', labelKey: 'handshakeTimeout', min: 1 },
  { key: 'graceful_shutdown_timeout_secs', labelKey: 'gracefulShutdown', min: 1 },
  { key: 'channel_capacity', labelKey: 'channelCap', min: 16 },
];

const parseNum = (val: string, fallback: number): number => {
  const n = Number(val);
  return Number.isFinite(n) ? n : fallback;
};

export function RuntimeConfigSections({ draft, onChange }: SectionProps) {
  const { t } = useI18n();
  const [kvKey, setKvKey] = useState('');
  const [kvVal, setKvVal] = useState('');

  const setField = <K extends keyof RuntimeConfigModel>(key: K, value: RuntimeConfigModel[K]) => {
    onChange({ ...draft, [key]: value });
  };

  const setForce = (patch: Partial<RuntimeConfigModel['force_shutdown']>) => {
    setField('force_shutdown', { ...draft.force_shutdown, ...patch });
  };

  const setSlow = (patch: Partial<RuntimeConfigModel['slow_subscriptions']>) => {
    setField('slow_subscriptions', { ...draft.slow_subscriptions, ...patch });
  };

  const addKvOverride = () => {
    const k = kvKey.trim();
    if (!k) return;
    setField('cluster_config', { ...draft.cluster_config, [k]: kvVal });
    setKvKey('');
    setKvVal('');
  };

  const kvEntries = Object.entries(draft.cluster_config);
  const startupOverride = STARTUP_KEYS.has(kvKey.trim());

  return (
    <div className="flex flex-col gap-6">
      <div>
        <h3 className="t-body font-semibold text-ink-1">{t.configs.secMqttTitle}</h3>
        <p className="t-sm text-ink-2 mt-0.5 mb-3">{t.configs.secMqttSub}</p>
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3 mb-3">
          {MQTT_NUM_FIELDS.map((spec) => {
            const label = spec.withBytes
              ? `${t.configs[spec.labelKey]} (${fmtBytes(draft[spec.key])})`
              : t.configs[spec.labelKey];
            return (
              <Field key={spec.key} label={label}>
                <input
                  type="number"
                  min={spec.min}
                  max={spec.max}
                  step={spec.step}
                  className="tabular-nums"
                  value={draft[spec.key]}
                  onChange={(e) => setField(spec.key, parseNum(e.target.value, draft[spec.key]))}
                />
              </Field>
            );
          })}
        </div>
        <ToggleSwitch
          label={t.configs.storeQos0}
          description={t.configs.storeQos0Desc}
          checked={draft.mqueue_store_qos0}
          onChange={(v) => setField('mqueue_store_qos0', v)}
        />
      </div>

      <div className="pt-5 border-t border-line">
        <h3 className="t-body font-semibold text-ink-1">{t.configs.secForceTitle}</h3>
        <p className="t-sm text-ink-2 mt-0.5 mb-3">{t.configs.secForceSub}</p>
        <ToggleSwitch
          label={t.configs.enableForce}
          description={t.configs.enableForceDesc}
          checked={draft.force_shutdown.enable}
          onChange={(v) => setForce({ enable: v })}
        />
        <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 mt-3">
          <Field label={t.configs.maxMailbox}>
            <input
              type="number"
              min={0}
              className="tabular-nums"
              value={draft.force_shutdown.max_mailbox_size}
              onChange={(e) => setForce({ max_mailbox_size: parseNum(e.target.value, draft.force_shutdown.max_mailbox_size) })}
            />
          </Field>
          <Field label={`${t.configs.maxHeap} (${fmtBytes(draft.force_shutdown.max_heap_size)})`}>
            <input
              type="number"
              min={0}
              className="tabular-nums"
              value={draft.force_shutdown.max_heap_size}
              onChange={(e) => setForce({ max_heap_size: parseNum(e.target.value, draft.force_shutdown.max_heap_size) })}
            />
          </Field>
        </div>
      </div>

      <div className="pt-5 border-t border-line">
        <h3 className="t-body font-semibold text-ink-1">{t.configs.secDashTitle}</h3>
        <p className="t-sm text-ink-2 mt-0.5 mb-3">{t.configs.secDashSub}</p>
        <div className="flex flex-col gap-2 mb-3">
          <ToggleSwitch
            label={t.configs.enforceAuth}
            description={t.configs.enforceAuthDesc}
            checked={draft.dashboard.enforce_auth}
            onChange={(v) => setField('dashboard', { enforce_auth: v })}
          />
          <ToggleSwitch
            label={t.configs.trackSlowSubs}
            description={t.configs.trackSlowSubsDesc}
            checked={draft.slow_subscriptions.enabled}
            onChange={(v) => setSlow({ enabled: v })}
          />
        </div>
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
          <Field label={t.configs.latencyThreshold}>
            <input
              type="number"
              min={1}
              className="tabular-nums"
              value={draft.slow_subscriptions.threshold_ms}
              onChange={(e) => setSlow({ threshold_ms: parseNum(e.target.value, draft.slow_subscriptions.threshold_ms) })}
            />
          </Field>
          <Field label={t.configs.topKRetained}>
            <input
              type="number"
              min={1}
              className="tabular-nums"
              value={draft.slow_subscriptions.top_k}
              onChange={(e) => setSlow({ top_k: parseNum(e.target.value, draft.slow_subscriptions.top_k) })}
            />
          </Field>
          <Field label={t.configs.expireInterval}>
            <input
              type="number"
              min={1}
              className="tabular-nums"
              value={draft.slow_subscriptions.expire_interval_secs}
              onChange={(e) => setSlow({ expire_interval_secs: parseNum(e.target.value, draft.slow_subscriptions.expire_interval_secs) })}
            />
          </Field>
          <Field label={t.configs.measurePhase}>
            <select
              value={draft.slow_subscriptions.stats_type}
              onChange={(e) => setSlow({ stats_type: e.target.value as 'whole' | 'internal' | 'response' })}
            >
              <option value="whole">whole</option>
              <option value="internal">internal</option>
              <option value="response">response</option>
            </select>
          </Field>
        </div>
      </div>

      <div className="pt-5 border-t border-line">
        <h3 className="t-body font-semibold text-ink-1 mb-3">{t.configs.secNetTitle}</h3>
        <ToggleSwitch
          label="TCP_NODELAY"
          description={t.configs.tcpNodelayDesc}
          checked={draft.tcp_nodelay}
          onChange={(v) => setField('tcp_nodelay', v)}
        />
      </div>

      <section className="pt-5 border-t border-line">
        <h3 className="t-body font-semibold text-ink-1">{t.configs.secStartupTitle}</h3>
        <p className="t-sm text-ink-2 mt-0.5 mb-3">{t.configs.secStartupSub}</p>
        <KvGrid
          cols={3}
          items={[
            { label: t.configs.mqttTcpBind, value: draft.listen_addr, mono: true },
            { label: t.configs.mqttTlsBind, value: draft.tls_listen_addr || t.common.disabled, mono: true },
            { label: t.configs.wsBind, value: draft.ws_listen_addr || t.common.disabled, mono: true },
            { label: t.configs.mgmtHttp, value: draft.stats_addr || t.common.disabled, mono: true },
            { label: t.configs.dataDir, value: draft.data_dir || t.configs.memoryOnly, mono: true },
            { label: t.configs.wsMountPath, value: draft.ws_path, mono: true },
            { label: t.configs.proxyProtocol, value: draft.proxy_protocol ? t.common.enabled : t.common.disabled },
            { label: t.configs.tcpBacklog, value: String(draft.tcp_backlog), numeric: true },
            { label: t.configs.sysInterval, value: String(draft.sys_interval_secs), numeric: true },
          ]}
        />
      </section>

      <div className="pt-5 border-t border-line">
        <h3 className="t-body font-semibold text-ink-1">{t.configs.secKvTitle}</h3>
        <p className="t-sm text-ink-2 mt-0.5 mb-3">{t.configs.secKvSub}</p>
        <div className="grid grid-cols-1 sm:grid-cols-[1fr_1fr_auto] gap-2.5 items-end mb-3">
          <Field label={t.configs.configKey}>
            <input
              className="font-mono"
              value={kvKey}
              autoCorrect="off"
              autoCapitalize="none"
              spellCheck={false}
              aria-invalid={startupOverride || undefined}
              aria-describedby={startupOverride ? 'startup-kv-hint' : undefined}
              onChange={(e) => setKvKey(e.target.value)}
              placeholder="max_inflight"
            />
          </Field>
          <Field label={t.configs.configValue}>
            <input className="font-mono" value={kvVal} onChange={(e) => setKvVal(e.target.value)} placeholder="64" />
          </Field>
          <button type="button" className="btn" disabled={startupOverride} onClick={addKvOverride}>
            {t.configs.addOverride}
          </button>
        </div>
        {startupOverride && <p id="startup-kv-hint" role="status" className="t-sm text-warn mb-3">{t.configs.secStartupSub}</p>}
        {kvEntries.length ? (
          <div className="overflow-x-auto">
            <table className="data-table">
              <thead>
                <tr>
                  <th scope="col">{t.configs.colKey}</th>
                  <th scope="col">{t.configs.configValue}</th>
                </tr>
              </thead>
              <tbody>
                {kvEntries.map(([k, v]) => (
                  <tr key={k}>
                    <td className="font-mono font-semibold">{k}</td>
                    <td className="font-mono">{v}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <p className="t-sm text-ink-2 py-2">{t.configs.noKvOverrides}</p>
        )}
      </div>
    </div>
  );
}
