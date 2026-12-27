import { useCallback, useRef, useState } from 'react';
import { ShieldCheck } from 'lucide-react';
import { api, usePoll } from '../../lib/api';
import { fmtNum } from '../../lib/format';
import { useI18n } from '../../lib/i18n';
import type { KmsBackendKind, KmsSelfTestResult, KmsVaultStatus } from '../../types/api';
import { SegmentedControl } from '../../components/SegmentedControl';
import { useToast } from '../../components/Toast';
import { Field, KvGrid, Panel, StatusTag } from '../../components/UiPrimitives';

function normalizeProvider(raw?: string): KmsBackendKind {
  if (raw === 'vault' || raw === 'aws_kms' || raw === 'local') return raw;
  return 'local';
}

function redactCiphertext(raw?: string): string {
  if (!raw) return '-';
  if (raw.length <= 24) return raw;
  return `${raw.slice(0, 14)}...${raw.slice(-8)}`;
}

export function KmsVaultPanel({ pollMs, refreshSeq }: { pollMs: number; refreshSeq: number }) {
  const { t } = useI18n();
  const notify = useToast();
  const hydratedRef = useRef(false);

  const [status, setStatus] = useState<KmsVaultStatus | null>(null);
  const [unavailable, setUnavailable] = useState(false);
  const [saving, setSaving] = useState(false);
  const [testing, setTesting] = useState(false);
  const [testRes, setTestRes] = useState<KmsSelfTestResult | null>(null);

  const [provider, setProvider] = useState<KmsBackendKind>('local');
  const [form, setForm] = useState({
    active_key_id: 'default',
    master_key: '',
    vault_addr: 'https://127.0.0.1:8200',
    vault_mount: 'transit',
    vault_key_name: 'relayx-master',
    vault_namespace: '',
    vault_token: '',
    aws_region: 'us-east-1',
    aws_key_id: '',
    aws_endpoint: '',
    access_key_id: '',
    secret_access_key: '',
  });

  const load = useCallback(async (signal?: AbortSignal) => {
    try {
      const data = await api<KmsVaultStatus>('/api/v5/vault/kms', { signal });
      setStatus(data);
      setUnavailable(false);
      if (!hydratedRef.current) {
        hydratedRef.current = true;
        setProvider(normalizeProvider(String(data.provider || data.backend || 'local')));
        setForm((cur) => ({
          ...cur,
          active_key_id: data.active_key_id || data.key_id || cur.active_key_id,
          vault_addr: data.vault_addr || cur.vault_addr,
          vault_mount: data.vault_mount || cur.vault_mount,
          vault_key_name: data.vault_key_name || cur.vault_key_name,
          vault_namespace: data.vault_namespace || '',
          aws_region: data.aws_region || cur.aws_region,
          aws_key_id: data.aws_key_id || '',
          aws_endpoint: data.aws_endpoint || '',
        }));
      }
    } catch {
      setUnavailable(true);
    }
  }, []);

  const reload = usePoll(load, pollMs, true, refreshSeq);

  const providerLabel = (kind: KmsBackendKind): string => {
    if (kind === 'vault') return t.kms.providerVault;
    if (kind === 'aws_kms') return t.kms.providerAws;
    return t.kms.providerLocal;
  };

  const saveConfig = async () => {
    setSaving(true);
    const body: Record<string, unknown> = { provider, backend: provider };
    if (provider === 'local') {
      if (form.active_key_id.trim()) body.active_key_id = form.active_key_id.trim();
      if (form.master_key.trim()) body.master_key = form.master_key.trim();
    } else if (provider === 'vault') {
      body.vault_addr = form.vault_addr.trim();
      body.vault_mount = form.vault_mount.trim() || 'transit';
      body.vault_key_name = form.vault_key_name.trim();
      if (form.vault_namespace.trim()) body.vault_namespace = form.vault_namespace.trim();
      if (form.vault_token.trim()) body.vault_token = form.vault_token.trim();
    } else {
      body.aws_region = form.aws_region.trim();
      body.aws_key_id = form.aws_key_id.trim();
      if (form.aws_endpoint.trim()) body.aws_endpoint = form.aws_endpoint.trim();
      if (form.access_key_id.trim()) body.access_key_id = form.access_key_id.trim();
      if (form.secret_access_key.trim()) body.secret_access_key = form.secret_access_key.trim();
    }
    try {
      await api('/api/v5/vault/kms', { method: 'PUT', body: JSON.stringify(body) });
      setForm((f) => ({ ...f, master_key: '', vault_token: '', access_key_id: '', secret_access_key: '' }));
      hydratedRef.current = false;
      notify(t.kms.saved);
      reload();
    } catch (err) {
      notify(err instanceof Error ? err.message : t.kms.saveFailed, 'error');
    } finally {
      setSaving(false);
    }
  };

  const runSelfTest = async () => {
    setTesting(true);
    try {
      const res = await api<KmsSelfTestResult>('/api/v5/vault/kms/test', {
        method: 'POST',
        body: JSON.stringify({}),
      });
      setTestRes(res);
      const passed = res.ok === true || res.passed === true;
      notify(passed ? t.kms.testPassed : res.error || t.kms.testFailed, passed ? 'info' : 'error');
    } catch (err) {
      const msg = err instanceof Error ? err.message : t.kms.testFailed;
      setTestRes({ ok: false, provider, error: msg });
      notify(msg, 'error');
    } finally {
      setTesting(false);
    }
  };

  const activeKind = normalizeProvider(String(status?.provider || status?.backend || provider));
  const hasCreds =
    activeKind === 'vault'
      ? Boolean(status?.has_vault_token)
      : activeKind === 'aws_kms'
        ? Boolean(status?.has_aws_credentials)
        : Boolean(status?.enabled);
  const testPassed = testRes ? testRes.ok === true || testRes.passed === true : null;

  return (
    <div className="flex flex-col gap-5">
      <Panel
        title={t.kms.statusTitle}
        subtitle={t.kms.statusSub}
        actions={
          <StatusTag
            label={status?.enabled ? t.kms.stateEnabled : t.kms.stateDisabled}
            tone={status?.enabled ? 'ok' : 'warn'}
          />
        }
      >
        {unavailable ? (
          <p className="t-sm text-warn mb-3">{t.kms.endpointUnavailable}</p>
        ) : null}
        <KvGrid
          cols={3}
          items={[
            { label: t.kms.provider, value: providerLabel(activeKind) },
            { label: t.kms.vaultState, value: status?.enabled ? t.kms.stateEnabled : t.kms.stateDisabled },
            { label: t.kms.activeKeyId, value: status?.active_key_id || status?.key_id || status?.vault_key_name || status?.aws_key_id || '-', mono: true },
            { label: t.kms.credStatus, value: hasCreds ? t.kms.credConfigured : t.kms.credNotSet },
            { label: t.kms.cacheTtl, value: status?.cache_ttl_secs ? `${fmtNum(status.cache_ttl_secs)}s` : '-', numeric: true },
            { label: t.kms.keyringCount, value: fmtNum(status?.key_ids?.length ?? (status?.enabled ? 1 : 0)), numeric: true },
          ]}
        />
      </Panel>

      <Panel
        title={t.kms.configTitle}
        subtitle={t.kms.configSub}
        actions={
          <button type="button" className="btn btn-primary" disabled={saving} onClick={saveConfig}>
            {t.common.save}
          </button>
        }
      >
        <div className="mb-4 max-w-full overflow-x-auto">
          <SegmentedControl
            className="max-w-full overflow-x-auto"
            ariaLabel={t.kms.providerAria}
            value={provider}
            onChange={setProvider}
            options={[
              { value: 'local', label: t.kms.providerLocal },
              { value: 'vault', label: t.kms.providerVault },
              { value: 'aws_kms', label: t.kms.providerAws },
            ]}
          />
        </div>

        {provider === 'local' ? (
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <Field label={t.kms.activeKeyId}>
              <input className="font-mono" value={form.active_key_id} onChange={(e) => setForm((f) => ({ ...f, active_key_id: e.target.value }))} placeholder="default" />
            </Field>
            <Field label={t.kms.localMasterKey}>
              <input type="password" className="font-mono" value={form.master_key} onChange={(e) => setForm((f) => ({ ...f, master_key: e.target.value }))} placeholder={t.kms.localMasterKeyHint} />
            </Field>
          </div>
        ) : provider === 'vault' ? (
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <Field label={t.kms.vaultAddr}>
              <input className="font-mono" value={form.vault_addr} onChange={(e) => setForm((f) => ({ ...f, vault_addr: e.target.value }))} placeholder="https://vault.internal:8200" />
            </Field>
            <Field label={t.kms.vaultMount}>
              <input className="font-mono" value={form.vault_mount} onChange={(e) => setForm((f) => ({ ...f, vault_mount: e.target.value }))} placeholder="transit" />
            </Field>
            <Field label={t.kms.vaultKeyName}>
              <input className="font-mono" value={form.vault_key_name} onChange={(e) => setForm((f) => ({ ...f, vault_key_name: e.target.value }))} placeholder="relayx-master" />
            </Field>
            <Field label={t.kms.vaultNamespace}>
              <input className="font-mono" value={form.vault_namespace} onChange={(e) => setForm((f) => ({ ...f, vault_namespace: e.target.value }))} />
            </Field>
            <Field label={t.kms.vaultToken} className="sm:col-span-2">
              <input type="password" className="font-mono" value={form.vault_token} onChange={(e) => setForm((f) => ({ ...f, vault_token: e.target.value }))} placeholder={t.kms.secretKeepHint} />
            </Field>
          </div>
        ) : (
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <Field label={t.kms.awsRegion}>
              <input className="font-mono" value={form.aws_region} onChange={(e) => setForm((f) => ({ ...f, aws_region: e.target.value }))} placeholder="us-east-1" />
            </Field>
            <Field label={t.kms.awsKeyId}>
              <input className="font-mono" value={form.aws_key_id} onChange={(e) => setForm((f) => ({ ...f, aws_key_id: e.target.value }))} placeholder="alias/relayx-vault" />
            </Field>
            <Field label={t.kms.awsEndpoint} className="sm:col-span-2">
              <input className="font-mono" value={form.aws_endpoint} onChange={(e) => setForm((f) => ({ ...f, aws_endpoint: e.target.value }))} placeholder="http://localhost:4566" />
            </Field>
            <Field label={t.kms.awsAccessKey}>
              <input className="font-mono" value={form.access_key_id} onChange={(e) => setForm((f) => ({ ...f, access_key_id: e.target.value }))} placeholder={t.kms.secretKeepHint} />
            </Field>
            <Field label={t.kms.awsSecretKey}>
              <input type="password" className="font-mono" value={form.secret_access_key} onChange={(e) => setForm((f) => ({ ...f, secret_access_key: e.target.value }))} placeholder={t.kms.secretKeepHint} />
            </Field>
          </div>
        )}
      </Panel>

      <Panel
        title={t.kms.testTitle}
        subtitle={t.kms.testSub}
        actions={
          <>
            {testPassed !== null ? (
              <StatusTag label={testPassed ? t.kms.testPassed : t.kms.testFailed} tone={testPassed ? 'ok' : 'danger'} />
            ) : null}
            <button type="button" className="btn btn-primary" disabled={testing} onClick={runSelfTest}>
              <ShieldCheck className="w-3.5 h-3.5" />
              <span>{testing ? t.kms.testing : t.kms.runSelfTest}</span>
            </button>
          </>
        }
      >
        {testRes ? (
          <KvGrid
            cols={2}
            items={[
              { label: t.kms.provider, value: testRes.provider || providerLabel(activeKind), mono: true },
              {
                label: t.kms.testLatency,
                value:
                  testRes.roundtrip_ms !== undefined || testRes.latency_ms !== undefined
                    ? `${fmtNum(testRes.roundtrip_ms ?? testRes.latency_ms)} ms`
                    : '-',
                numeric: true,
              },
              { label: t.kms.testCiphertext, value: redactCiphertext(testRes.ciphertext), mono: true },
              { label: t.kms.testError, value: testRes.error || '-' },
            ]}
          />
        ) : (
          <p className="t-sm text-ink-2">{t.kms.testIdle}</p>
        )}
      </Panel>
    </div>
  );
}
