import { useCallback, useState } from 'react';
import { api, usePoll } from '../lib/api';
import { fmtBytes, fmtJson, fmtNum } from '../lib/format';
import { useI18n } from '../lib/i18n';
import type {
  FileTransferStats,
  LdapSsoConfigView,
  OtelStatus,
  SamlSsoConfigView,
  SsoConfigView,
} from '../types/api';
import { useToast } from '../components/Toast';
import { Field, KvGrid, Panel, SectionHead, StatusTag } from '../components/UiPrimitives';
import { LdapSsoPanel } from './sso/LdapSsoPanel';
import { OidcSsoPanel } from './sso/OidcSsoPanel';
import { SamlSsoPanel } from './sso/SamlSsoPanel';

interface TelemetrySsoViewProps {
  pollMs: number;
  refreshSeq: number;
}

export function TelemetrySsoView({ pollMs, refreshSeq }: TelemetrySsoViewProps) {
  const { t } = useI18n();
  const [otel, setOtel] = useState<OtelStatus>({ enabled: false });
  const [otelEn, setOtelEn] = useState('false');
  const [otelEp, setOtelEp] = useState('');
  const [otelSvc, setOtelSvc] = useState('relayx');
  const [otelRatio, setOtelRatio] = useState('1.0');
  const [otelMetricsEn, setOtelMetricsEn] = useState('false');

  const [ft, setFt] = useState<FileTransferStats>({});
  const [sso, setSso] = useState<SsoConfigView>({ enabled: false });
  const [saml, setSaml] = useState<SamlSsoConfigView>({ enabled: false });
  const [ldap, setLdap] = useState<LdapSsoConfigView>({ enabled: false });
  const [hydrated, setHydrated] = useState(false);

  const notify = useToast();

  const load = useCallback(
    async (signal?: AbortSignal) => {
      const [oRes, fRes, oidcRes, samlRes, ldapRes] = await Promise.all([
        api<OtelStatus>('/api/v5/telemetry/otel', { signal }),
        api<FileTransferStats>('/api/v5/file_transfer', { signal }),
        api<SsoConfigView>('/api/v5/sso', { signal }),
        api<SamlSsoConfigView>('/api/v5/sso/saml', { signal }),
        api<LdapSsoConfigView>('/api/v5/sso/ldap', { signal }),
      ]);
      setOtel(oRes);
      setFt(fRes);
      setSso(oidcRes);
      setSaml(samlRes);
      setLdap(ldapRes);
      if (!hydrated) {
        setOtelEn(String(Boolean(oRes.enabled)));
        setOtelEp(oRes.endpoint || '');
        setOtelSvc(oRes.service_name || 'relayx');
        setOtelRatio(String(oRes.sample_ratio ?? 1.0));
        setOtelMetricsEn(String(Boolean(oRes.metrics_enabled)));
        setHydrated(true);
      }
    },
    [hydrated],
  );

  const reload = usePoll(load, pollMs, true, refreshSeq);

  const saveOtel = async () => {
    try {
      await api('/api/v5/telemetry/otel', {
        method: 'PUT',
        body: JSON.stringify({
          enabled: otelEn === 'true',
          endpoint: otelEp.trim(),
          service_name: otelSvc.trim() || 'relayx',
          sample_ratio: Number(otelRatio),
          metrics_enabled: otelMetricsEn === 'true',
        }),
      });
      notify(t.sso.otelSaved);
      reload();
    } catch (err) {
      notify(err instanceof Error ? err.message : t.sso.updateFail, 'error');
    }
  };

  const reloadCrl = async () => {
    try {
      const res = await api<{ revoked_count?: number }>('/api/v5/revocation/crl/reload', {
        method: 'POST',
        body: '{}',
      });
      notify(t.sso.crlReloaded.replace('{count}', String(res.revoked_count ?? 0)));
    } catch (err) {
      notify(err instanceof Error ? err.message : t.sso.crlFail, 'error');
    }
  };

  return (
    <div className="flex flex-col gap-5">
      <SectionHead
        title={t.sso.pageTitle}
        subtitle={t.sso.pageSub}
        actions={
          <button type="button" className="btn" onClick={reload}>
            {t.common.refresh}
          </button>
        }
      />

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <Panel
          title={t.sso.otelTitle}
          subtitle={t.sso.otelSub}
          actions={
            <StatusTag
              label={otel.enabled ? t.common.enabled : t.common.disabled}
              tone={otel.enabled ? 'ok' : 'neutral'}
            />
          }
        >
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5 mb-3">
            <Field label={t.common.status}>
              <select value={otelEn} onChange={(e) => setOtelEn(e.target.value)}>
                <option value="false">{t.common.disabled}</option>
                <option value="true">{t.common.enabled}</option>
              </select>
            </Field>
            <Field label={t.sso.serviceName}>
              <input className="font-mono" value={otelSvc} onChange={(e) => setOtelSvc(e.target.value)} />
            </Field>
            <Field label={t.sso.otlpEndpoint}>
              <input
                className="font-mono"
                value={otelEp}
                onChange={(e) => setOtelEp(e.target.value)}
                placeholder="http://127.0.0.1:4318/v1/traces"
              />
            </Field>
            <Field label={t.sso.sampleRatio}>
              <input
                type="number"
                step="0.1"
                min={0}
                max={1}
                value={otelRatio}
                onChange={(e) => setOtelRatio(e.target.value)}
              />
            </Field>
            <Field label={t.sso.metricsExportField}>
              <select value={otelMetricsEn} onChange={(e) => setOtelMetricsEn(e.target.value)}>
                <option value="false">{t.common.disabled}</option>
                <option value="true">{t.common.enabled}</option>
              </select>
            </Field>
          </div>
          <div className="mb-4">
            <button type="button" className="btn btn-primary" onClick={saveOtel}>
              {t.sso.applyOtel}
            </button>
          </div>
          <KvGrid
            items={[
              { label: t.sso.spansExported, value: fmtNum(otel.spans_exported), numeric: true },
              { label: t.sso.spansDropped, value: fmtNum(otel.spans_dropped), numeric: true },
              { label: t.sso.exportErrors, value: fmtNum(otel.export_errors ?? otel.export_failures), numeric: true },
              { label: t.sso.metricsExport, value: otel.metrics_enabled ? t.common.enabled : t.common.disabled },
              { label: t.sso.metricsExported, value: fmtNum(otel.metrics_exported), numeric: true },
              { label: t.sso.metricsErrors, value: fmtNum(otel.metrics_export_errors), numeric: true },
            ]}
          />
        </Panel>

        <Panel
          title={t.sso.fileCrlTitle}
          subtitle={t.sso.fileCrlSub}
          actions={
            <button type="button" className="btn" onClick={reloadCrl}>
              {t.sso.reloadCrl}
            </button>
          }
        >
          <KvGrid
            items={[
              { label: t.sso.activeUploads, value: fmtNum(ft.active_transfers ?? ft.active_uploads), numeric: true },
              { label: t.sso.completedFiles, value: fmtNum(ft.completed_files), numeric: true },
              { label: t.sso.bytesStored, value: fmtBytes(ft.bytes_received ?? ft.total_bytes), numeric: true },
            ]}
          />
          <pre className="code-box mt-3">{fmtJson(ft)}</pre>
        </Panel>
      </div>

      <OidcSsoPanel config={sso} loaded={hydrated} onSaved={reload} />
      <SamlSsoPanel config={saml} loaded={hydrated} onSaved={reload} />
      <LdapSsoPanel config={ldap} loaded={hydrated} onSaved={reload} />
    </div>
  );
}
