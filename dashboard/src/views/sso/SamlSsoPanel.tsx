import { useEffect, useRef, useState } from 'react';
import { Copy, ExternalLink } from 'lucide-react';
import { api } from '../../lib/api';
import { fmtNum } from '../../lib/format';
import { useI18n } from '../../lib/i18n';
import type { SamlSsoConfigView } from '../../types/api';
import { useToast } from '../../components/Toast';
import { Field, KvGrid, Panel, StatusTag, ToggleSwitch } from '../../components/UiPrimitives';

interface SamlSsoPanelProps {
  config: SamlSsoConfigView;
  loaded: boolean;
  onSaved: () => void;
}

function parseRoleMapping(raw: string, objErr: string, valErr: string): Record<string, string> {
  const trimmed = raw.trim();
  if (!trimmed) return {};
  const parsed: unknown = JSON.parse(trimmed);
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error(objErr);
  }
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(parsed as Record<string, unknown>)) {
    if (typeof v !== 'string') throw new Error(valErr.replace('{key}', k));
    out[k] = v;
  }
  return out;
}

export function SamlSsoPanel({ config, loaded, onSaved }: SamlSsoPanelProps) {
  const { t } = useI18n();
  const notify = useToast();
  const hydratedRef = useRef(false);

  const [enabled, setEnabled] = useState(false);
  const [wantSigned, setWantSigned] = useState(true);
  const [entityId, setEntityId] = useState('https://relayx.local/saml/metadata');
  const [idpSsoUrl, setIdpSsoUrl] = useState('');
  const [acsUrl, setAcsUrl] = useState('http://127.0.0.1:18083/api/v5/sso/saml/acs');
  const [roleAttr, setRoleAttr] = useState('role');
  const [defaultRole, setDefaultRole] = useState('viewer');
  const [clockSkew, setClockSkew] = useState('60');
  const [idpCertPem, setIdpCertPem] = useState('');
  const [roleMappingJson, setRoleMappingJson] = useState('{}');
  const [saving, setSaving] = useState(false);

  useEffect(() => {
    if (!loaded || hydratedRef.current) return;
    setEnabled(Boolean(config.enabled));
    setWantSigned(config.want_assertions_signed ?? true);
    setEntityId(config.entity_id || 'https://relayx.local/saml/metadata');
    setIdpSsoUrl(config.idp_sso_url || '');
    setAcsUrl(config.acs_url || 'http://127.0.0.1:18083/api/v5/sso/saml/acs');
    setRoleAttr(config.role_attribute || 'role');
    setDefaultRole(config.default_role || 'viewer');
    setClockSkew(String(config.clock_skew_secs ?? 60));
    setRoleMappingJson(JSON.stringify(config.role_mapping ?? {}, null, 2));
    hydratedRef.current = true;
  }, [loaded, config]);

  const copyMetadataUrl = async () => {
    const url = `${window.location.origin}/api/v5/sso/saml/metadata`;
    try {
      await navigator.clipboard.writeText(url);
      notify(`${t.common.copied}: ${url}`);
    } catch {
      notify(url);
    }
  };

  const save = async () => {
    setSaving(true);
    try {
      const roleMapping = parseRoleMapping(roleMappingJson, t.sso.roleMapObjErr, t.sso.roleMapValErr);
      await api('/api/v5/sso/saml', {
        method: 'PUT',
        body: JSON.stringify({
          enabled,
          entity_id: entityId.trim(),
          idp_sso_url: idpSsoUrl.trim(),
          acs_url: acsUrl.trim(),
          idp_cert_pem: idpCertPem.trim() ? idpCertPem.trim() : null,
          role_attribute: roleAttr.trim() || 'role',
          default_role: defaultRole,
          role_mapping: roleMapping,
          want_assertions_signed: wantSigned,
          state_ttl_secs: config.state_ttl_secs,
          max_pending_states: config.max_pending_states,
          clock_skew_secs: Math.max(0, Number(clockSkew) || 0),
        }),
      });
      setIdpCertPem('');
      notify(t.sso.samlSaved);
      onSaved();
    } catch (err) {
      notify(err instanceof Error ? err.message : t.sso.updateFail, 'error');
    } finally {
      setSaving(false);
    }
  };

  return (
    <Panel
      title={t.sso.samlTitle}
      subtitle={t.sso.samlSub}
      actions={
        <div className="flex flex-wrap items-center gap-2">
          <a
            href="/api/v5/sso/saml/metadata"
            target="_blank"
            rel="noreferrer"
            className="btn"
          >
            <ExternalLink className="w-3.5 h-3.5" />
            <span>{t.sso.metadataXml}</span>
          </a>
          <button type="button" className="btn" onClick={copyMetadataUrl}>
            <Copy className="w-3.5 h-3.5" />
            <span>{t.sso.copyMetadataUrl}</span>
          </button>
          <StatusTag
            label={config.enabled ? t.common.enabled : t.common.disabled}
            tone={config.enabled ? 'ok' : 'neutral'}
          />
        </div>
      }
    >
      <div className="grid grid-cols-1 sm:grid-cols-2 gap-x-6 border-b border-line pb-2 mb-3">
        <ToggleSwitch label={t.sso.enableSaml} checked={enabled} onChange={setEnabled} />
        <ToggleSwitch label={t.sso.requireSigned} checked={wantSigned} onChange={setWantSigned} />
      </div>

      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-2.5 mb-2.5">
        <Field label={t.sso.entityId}>
          <input
            className="font-mono"
            value={entityId}
            onChange={(e) => setEntityId(e.target.value)}
            placeholder="https://relayx.example.com/saml/metadata"
          />
        </Field>
        <Field label={t.sso.idpSsoUrl}>
          <input
            className="font-mono"
            value={idpSsoUrl}
            onChange={(e) => setIdpSsoUrl(e.target.value)}
            placeholder="https://idp.example.com/saml/sso"
          />
        </Field>
        <Field label={t.sso.acsUrl}>
          <input
            className="font-mono"
            value={acsUrl}
            onChange={(e) => setAcsUrl(e.target.value)}
            placeholder="http://127.0.0.1:18083/api/v5/sso/saml/acs"
          />
        </Field>
        <Field label={t.sso.roleAttribute}>
          <input className="font-mono" value={roleAttr} onChange={(e) => setRoleAttr(e.target.value)} />
        </Field>
        <Field label={t.sso.defaultRole}>
          <select value={defaultRole} onChange={(e) => setDefaultRole(e.target.value)}>
            <option value="viewer">viewer</option>
            <option value="auditor">auditor</option>
            <option value="operator">operator</option>
            <option value="administrator">administrator</option>
          </select>
        </Field>
        <Field label={t.sso.clockSkew}>
          <input type="number" min={0} value={clockSkew} onChange={(e) => setClockSkew(e.target.value)} />
        </Field>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-2.5 mb-3">
        <Field label={t.sso.idpCertPem}>
          <textarea
            rows={3}
            className="font-mono"
            value={idpCertPem}
            onChange={(e) => setIdpCertPem(e.target.value)}
            placeholder={config.has_idp_cert ? t.sso.idpCertKeepPlaceholder : t.sso.idpCertNewPlaceholder}
          />
        </Field>
        <Field label={t.sso.roleMappingJson}>
          <textarea
            rows={3}
            className="font-mono"
            value={roleMappingJson}
            onChange={(e) => setRoleMappingJson(e.target.value)}
            placeholder='{"admins": "administrator"}'
          />
        </Field>
      </div>

      <div className="mb-4">
        <button type="button" disabled={!loaded || saving} className="btn btn-primary" onClick={save}>
          {t.sso.saveSaml}
        </button>
      </div>

      <KvGrid
        items={[
          { label: t.sso.certConfigured, value: config.has_idp_cert ? t.common.enabled : t.common.none },
          { label: t.sso.certSubject, value: config.idp_cert_subject || '-', mono: true },
          { label: t.sso.pendingStates, value: fmtNum(config.pending_states), numeric: true },
        ]}
      />
    </Panel>
  );
}
