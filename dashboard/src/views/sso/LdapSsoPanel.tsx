import { useEffect, useRef, useState } from 'react';
import { Eye, EyeOff } from 'lucide-react';
import { api } from '../../lib/api';
import { useI18n } from '../../lib/i18n';
import type { LdapSsoConfigView } from '../../types/api';
import { useToast } from '../../components/Toast';
import { Field, Panel, StatusTag, ToggleSwitch } from '../../components/UiPrimitives';

interface LdapSsoPanelProps {
  config: LdapSsoConfigView;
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

export function LdapSsoPanel({ config, loaded, onSaved }: LdapSsoPanelProps) {
  const { t } = useI18n();
  const notify = useToast();
  const hydratedRef = useRef(false);

  const [enabled, setEnabled] = useState(false);
  const [useTls, setUseTls] = useState(false);
  const [useStartTls, setUseStartTls] = useState(false);
  const [server, setServer] = useState('');
  const [baseDn, setBaseDn] = useState('');
  const [bindDn, setBindDn] = useState('');
  const [bindPassword, setBindPassword] = useState('');
  const [showBindPwd, setShowBindPwd] = useState(false);
  const [userDnTemplate, setUserDnTemplate] = useState('');
  const [filter, setFilter] = useState('(uid=${username})');
  const [groupAttr, setGroupAttr] = useState('memberOf');
  const [defaultRole, setDefaultRole] = useState('viewer');
  const [timeoutMs, setTimeoutMs] = useState('5000');
  const [roleMappingJson, setRoleMappingJson] = useState('{}');
  const [saving, setSaving] = useState(false);

  useEffect(() => {
    if (!loaded || hydratedRef.current) return;
    setEnabled(Boolean(config.enabled));
    setUseTls(Boolean(config.use_tls));
    setUseStartTls(Boolean(config.use_starttls));
    setServer(config.server || '');
    setBaseDn(config.base_dn || '');
    setBindDn(config.bind_dn || '');
    setUserDnTemplate(config.user_dn_template || '');
    setFilter(config.filter || '(uid=${username})');
    setGroupAttr(config.group_attribute || 'memberOf');
    setDefaultRole(config.default_role || 'viewer');
    setTimeoutMs(String(config.timeout_ms ?? 5000));
    setRoleMappingJson(JSON.stringify(config.role_mapping ?? {}, null, 2));
    hydratedRef.current = true;
  }, [loaded, config]);

  const toggleTls = (next: boolean) => {
    setUseTls(next);
    if (next) setUseStartTls(false);
  };

  const toggleStartTls = (next: boolean) => {
    setUseStartTls(next);
    if (next) setUseTls(false);
  };

  const save = async () => {
    setSaving(true);
    try {
      const roleMapping = parseRoleMapping(roleMappingJson, t.sso.roleMapObjErr, t.sso.roleMapValErr);
      await api('/api/v5/sso/ldap', {
        method: 'PUT',
        body: JSON.stringify({
          enabled,
          server: server.trim(),
          use_tls: useTls,
          use_starttls: useStartTls,
          bind_dn: bindDn.trim() || null,
          bind_password: bindPassword ? bindPassword : null,
          base_dn: baseDn.trim(),
          user_dn_template: userDnTemplate.trim() || null,
          filter: filter.trim() || '(uid=${username})',
          group_attribute: groupAttr.trim() || 'memberOf',
          role_mapping: roleMapping,
          default_role: defaultRole,
          timeout_ms: Math.max(100, Number(timeoutMs) || 5000),
        }),
      });
      setBindPassword('');
      notify(t.sso.ldapSaved);
      onSaved();
    } catch (err) {
      notify(err instanceof Error ? err.message : t.sso.updateFail, 'error');
    } finally {
      setSaving(false);
    }
  };

  return (
    <Panel
      title={t.sso.ldapTitle}
      subtitle={t.sso.ldapSub}
      actions={
        <StatusTag
          label={config.enabled ? t.common.enabled : t.common.disabled}
          tone={config.enabled ? 'ok' : 'neutral'}
        />
      }
    >
      <div className="grid grid-cols-1 sm:grid-cols-3 gap-x-6 border-b border-line pb-2 mb-3">
        <ToggleSwitch label={t.sso.enableLdap} checked={enabled} onChange={setEnabled} />
        <ToggleSwitch label={t.sso.useTls} checked={useTls} onChange={toggleTls} />
        <ToggleSwitch label={t.sso.useStartTls} checked={useStartTls} onChange={toggleStartTls} />
      </div>

      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-2.5 mb-2.5">
        <Field label={t.sso.server}>
          <input
            className="font-mono"
            value={server}
            onChange={(e) => setServer(e.target.value)}
            placeholder="ldap.example.com:636"
          />
        </Field>
        <Field label={t.sso.baseDn}>
          <input
            className="font-mono"
            value={baseDn}
            onChange={(e) => setBaseDn(e.target.value)}
            placeholder="ou=users,dc=example,dc=com"
          />
        </Field>
        <Field label={t.sso.bindDn}>
          <input
            className="font-mono"
            value={bindDn}
            onChange={(e) => setBindDn(e.target.value)}
            placeholder="cn=readonly,dc=example,dc=com"
          />
        </Field>
        <Field label={t.sso.bindPassword}>
          <div className="relative flex items-center">
            <input
              type={showBindPwd ? 'text' : 'password'}
              value={bindPassword}
              onChange={(e) => setBindPassword(e.target.value)}
              placeholder={config.has_bind_password ? t.sso.bindPasswordKeep : t.login.passwordPlaceholder}
              className="!pr-10"
            />
            <button
              type="button"
              onClick={() => setShowBindPwd((v) => !v)}
              aria-label={showBindPwd ? t.sso.hideBindPwd : t.sso.showBindPwd}
              className="absolute right-2 p-1 text-ink-2 hover:text-ink-1 cursor-pointer"
            >
              {showBindPwd ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
            </button>
          </div>
        </Field>
        <Field label={t.sso.userDnTemplate}>
          <input
            className="font-mono"
            value={userDnTemplate}
            onChange={(e) => setUserDnTemplate(e.target.value)}
            placeholder="uid=${username},ou=users,dc=example,dc=com"
          />
        </Field>
        <Field label={t.sso.searchFilter}>
          <input className="font-mono" value={filter} onChange={(e) => setFilter(e.target.value)} />
        </Field>
        <Field label={t.sso.groupAttribute}>
          <input className="font-mono" value={groupAttr} onChange={(e) => setGroupAttr(e.target.value)} />
        </Field>
        <Field label={t.sso.defaultRole}>
          <select value={defaultRole} onChange={(e) => setDefaultRole(e.target.value)}>
            <option value="viewer">viewer</option>
            <option value="auditor">auditor</option>
            <option value="operator">operator</option>
            <option value="administrator">administrator</option>
          </select>
        </Field>
        <Field label={t.sso.timeoutMs}>
          <input type="number" min={100} value={timeoutMs} onChange={(e) => setTimeoutMs(e.target.value)} />
        </Field>
      </div>

      <div className="mb-3">
        <Field label={t.sso.roleMappingJson}>
          <textarea
            rows={2}
            className="font-mono"
            value={roleMappingJson}
            onChange={(e) => setRoleMappingJson(e.target.value)}
            placeholder='{"cn=admins,ou=groups,dc=example,dc=com": "administrator"}'
          />
        </Field>
      </div>

      <button type="button" disabled={saving} className="btn btn-primary" onClick={save}>
        {t.sso.saveLdap}
      </button>
    </Panel>
  );
}
