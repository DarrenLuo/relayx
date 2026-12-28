import { useCallback, useRef, useState } from 'react';
import { Eye, EyeOff, Send } from 'lucide-react';
import { api, usePoll } from '../../lib/api';
import { fmtNum } from '../../lib/format';
import { useI18n } from '../../lib/i18n';
import type { AuditExportStatusView, AuditExportTestResult } from '../../types/api';
import { useToast } from '../../components/Toast';
import { Field, KvGrid, Panel, StatusTag, ToggleSwitch } from '../../components/UiPrimitives';

interface AuditExportPanelProps {
  pollMs: number;
  refreshSeq: number;
}

export function AuditExportPanel({ pollMs, refreshSeq }: AuditExportPanelProps) {
  const { t } = useI18n();
  const notify = useToast();
  const hydratedRef = useRef(false);

  const [status, setStatus] = useState<AuditExportStatusView | null>(null);
  const [unavailable, setUnavailable] = useState(false);
  const [saving, setSaving] = useState(false);
  const [testing, setTesting] = useState(false);
  const [showAuth, setShowAuth] = useState(false);

  const [enabled, setEnabled] = useState(false);
  const [syslogUdp, setSyslogUdp] = useState('');
  const [syslogTcp, setSyslogTcp] = useState('');
  const [facility, setFacility] = useState('16');
  const [appName, setAppName] = useState('relayx');
  const [webhookUrl, setWebhookUrl] = useState('');
  const [webhookAuth, setWebhookAuth] = useState('');
  const [batchSize, setBatchSize] = useState('50');
  const [flushMs, setFlushMs] = useState('1000');

  const load = useCallback(async (signal?: AbortSignal) => {
    try {
      const data = await api<AuditExportStatusView>('/api/v5/audit/export', { signal });
      setStatus(data);
      setUnavailable(false);
      if (!hydratedRef.current) {
        hydratedRef.current = true;
        setEnabled(Boolean(data.enabled));
        setSyslogUdp(data.syslog_udp_addr || '');
        setSyslogTcp(data.syslog_tcp_addr || '');
        setFacility(String(data.syslog_facility ?? 16));
        setAppName(data.syslog_app_name || 'relayx');
        setWebhookUrl(data.webhook_url || '');
        setBatchSize(String(data.batch_size ?? 50));
        setFlushMs(String(data.flush_interval_ms ?? 1000));
      }
    } catch (err) {
      if (err instanceof DOMException && err.name === 'AbortError') return;
      setUnavailable(true);
    }
  }, []);

  const reload = usePoll(load, pollMs, true, refreshSeq);

  const saveConfig = async () => {
    setSaving(true);
    const parsed = Number(facility);
    const fac = facility.trim() && Number.isFinite(parsed) ? Math.min(23, Math.max(0, Math.trunc(parsed))) : 16;
    try {
      await api('/api/v5/audit/export', {
        method: 'PUT',
        body: JSON.stringify({
          enabled,
          syslog_udp_addr: syslogUdp.trim() || null,
          syslog_tcp_addr: syslogTcp.trim() || null,
          syslog_facility: fac,
          syslog_app_name: appName.trim() || 'relayx',
          webhook_url: webhookUrl.trim() || null,
          webhook_auth_header: webhookAuth.trim() ? webhookAuth.trim() : null,
          batch_size: Math.max(1, Number(batchSize) || 50),
          flush_interval_ms: Math.max(100, Number(flushMs) || 1000),
        }),
      });
      setWebhookAuth('');
      hydratedRef.current = false;
      notify(t.auditExport.savedToast);
      reload();
    } catch (err) {
      notify(err instanceof Error ? err.message : t.auditExport.saveFailed, 'error');
    } finally {
      setSaving(false);
    }
  };

  const sendTest = async () => {
    setTesting(true);
    try {
      const res = await api<AuditExportTestResult>('/api/v5/audit/export/test', {
        method: 'POST',
        body: '{}',
      });
      const ok = res.ok !== false && res.passed !== false && !res.error;
      notify(ok ? (res.message || t.auditExport.testPassed) : (res.error || t.auditExport.testFailed), ok ? 'info' : 'error');
      reload();
    } catch (err) {
      notify(err instanceof Error ? err.message : t.auditExport.testFailed, 'error');
    } finally {
      setTesting(false);
    }
  };

  return (
    <Panel
      title={t.auditExport.title}
      subtitle={t.auditExport.subtitle}
      actions={
        <div className="flex flex-wrap items-center gap-2">
          <StatusTag
            label={status?.enabled ? t.common.enabled : t.common.disabled}
            tone={status?.enabled ? 'ok' : 'neutral'}
          />
          <button type="button" className="btn" disabled={testing} onClick={sendTest}>
            <Send className="w-3.5 h-3.5" />
            <span>{testing ? t.auditExport.testing : t.auditExport.testBtn}</span>
          </button>
          <button type="button" className="btn btn-primary" disabled={saving} onClick={saveConfig}>
            {t.auditExport.saveBtn}
          </button>
        </div>
      }
    >
      {unavailable ? <p className="t-sm text-warn mb-3">{t.auditExport.unavailable}</p> : null}

      <div className="border-b border-line pb-2 mb-3">
        <ToggleSwitch label={t.auditExport.enableToggle} checked={enabled} onChange={setEnabled} />
      </div>

      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-2.5 mb-3">
        <Field label={t.auditExport.syslogUdp}>
          <input
            className="font-mono"
            value={syslogUdp}
            onChange={(e) => setSyslogUdp(e.target.value)}
            placeholder="127.0.0.1:514"
          />
        </Field>
        <Field label={t.auditExport.syslogTcp}>
          <input
            className="font-mono"
            value={syslogTcp}
            onChange={(e) => setSyslogTcp(e.target.value)}
            placeholder="127.0.0.1:6514"
          />
        </Field>
        <Field label={t.auditExport.syslogFacility}>
          <input
            type="number"
            min={0}
            max={23}
            value={facility}
            onChange={(e) => setFacility(e.target.value)}
          />
        </Field>
        <Field label={t.auditExport.syslogAppName}>
          <input className="font-mono" value={appName} onChange={(e) => setAppName(e.target.value)} />
        </Field>
      </div>

      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-2.5 mb-4">
        <Field label={t.auditExport.webhookUrl}>
          <input
            className="font-mono"
            value={webhookUrl}
            onChange={(e) => setWebhookUrl(e.target.value)}
            placeholder="https://siem.example.com/ingest"
          />
        </Field>
        <Field label={t.auditExport.webhookAuth}>
          <div className="relative flex items-center">
            <input
              type={showAuth ? 'text' : 'password'}
              className="font-mono !pr-10"
              value={webhookAuth}
              onChange={(e) => setWebhookAuth(e.target.value)}
              placeholder={
                status?.has_webhook_auth_header
                  ? t.auditExport.webhookAuthKeep
                  : t.auditExport.webhookAuthPlaceholder
              }
            />
            <button
              type="button"
              onClick={() => setShowAuth((v) => !v)}
              aria-label={showAuth ? t.grpcPlugins.hideSecret : t.grpcPlugins.showSecret}
              className="absolute right-2 p-1 text-ink-2 hover:text-ink-1 cursor-pointer"
            >
              {showAuth ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
            </button>
          </div>
        </Field>
        <Field label={t.auditExport.batchSize}>
          <input type="number" min={1} value={batchSize} onChange={(e) => setBatchSize(e.target.value)} />
        </Field>
        <Field label={t.auditExport.flushIntervalMs}>
          <input type="number" min={100} value={flushMs} onChange={(e) => setFlushMs(e.target.value)} />
        </Field>
      </div>

      <KvGrid
        cols={3}
        items={[
          { label: t.auditExport.metricSyslog, value: fmtNum(status?.exported_syslog), numeric: true },
          { label: t.auditExport.metricWebhook, value: fmtNum(status?.exported_webhook), numeric: true },
          { label: t.auditExport.metricErrors, value: fmtNum(status?.export_errors), numeric: true },
          { label: t.auditExport.metricDropped, value: fmtNum(status?.dropped_queue_full), numeric: true },
          { label: t.auditExport.metricLastError, value: status?.last_error || '-', mono: true },
        ]}
      />
    </Panel>
  );
}
