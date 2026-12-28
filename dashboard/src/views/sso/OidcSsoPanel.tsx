import { useEffect, useRef, useState } from 'react';
import { api } from '../../lib/api';
import { fmtJson } from '../../lib/format';
import { useI18n } from '../../lib/i18n';
import type { SsoConfigView } from '../../types/api';
import { useToast } from '../../components/Toast';
import { Field, Panel, StatusTag, ToggleSwitch } from '../../components/UiPrimitives';

interface OidcSsoPanelProps {
  config: SsoConfigView;
  loaded: boolean;
  onSaved: () => void;
}

export function OidcSsoPanel({ config, loaded, onSaved }: OidcSsoPanelProps) {
  const { t } = useI18n();
  const notify = useToast();
  const hydratedRef = useRef(false);

  const [enabled, setEnabled] = useState(false);
  const [issuer, setIssuer] = useState('');
  const [clientId, setClientId] = useState('');
  const [authorizationEndpoint, setAuthorizationEndpoint] = useState('');
  const [tokenEndpoint, setTokenEndpoint] = useState('');
  const [clientSecret, setClientSecret] = useState('');
  const [scopes, setScopes] = useState('');
  const [jwksEndpoint, setJwksEndpoint] = useState('');
  const [redirectUri, setRedirectUri] = useState('');
  const [roleClaim, setRoleClaim] = useState('role');
  const [defaultRole, setDefaultRole] = useState('viewer');
  const [saving, setSaving] = useState(false);

  useEffect(() => {
    if (!loaded || hydratedRef.current) return;
    setEnabled(Boolean(config.enabled));
    setIssuer(config.issuer || '');
    setClientId(config.client_id || '');
    setAuthorizationEndpoint(config.authorization_endpoint ?? '');
    setTokenEndpoint(config.token_endpoint ?? '');
    setScopes(config.scopes ?? 'openid profile email');
    setJwksEndpoint(config.jwks_endpoint || '');
    setRedirectUri(config.redirect_uri || '');
    setRoleClaim(config.role_claim || 'role');
    setDefaultRole(config.default_role || 'viewer');
    hydratedRef.current = true;
  }, [loaded, config]);

  const save = async () => {
    setSaving(true);
    try {
      await api('/api/v5/sso', {
        method: 'PUT',
        body: JSON.stringify({
          enabled,
          issuer: issuer.trim(),
          client_id: clientId.trim(),
          authorization_endpoint: authorizationEndpoint.trim() || null,
          token_endpoint: tokenEndpoint.trim() || null,
          client_secret: clientSecret || undefined,
          scopes: scopes.trim(),
          allowed_audiences: config.allowed_audiences,
          state_ttl_secs: config.state_ttl_secs,
          max_pending_states: config.max_pending_states,
          jwks_endpoint: jwksEndpoint.trim() || null,
          redirect_uri: redirectUri.trim(),
          role_claim: roleClaim.trim() || 'role',
          default_role: defaultRole,
        }),
      });
      setClientSecret('');
      notify(t.sso.oidcSaved);
      onSaved();
    } catch (err) {
      notify(err instanceof Error ? err.message : t.sso.updateFail, 'error');
    } finally {
      setSaving(false);
    }
  };

  return (
    <Panel
      title={t.sso.oidcTitle}
      subtitle={t.sso.oidcSub}
      actions={
        <StatusTag
          label={config.enabled ? t.common.enabled : t.common.disabled}
          tone={config.enabled ? 'ok' : 'neutral'}
        />
      }
    >
      <div className="mb-3 border-b border-line pb-2">
        <ToggleSwitch label={t.common.enabled} checked={enabled} onChange={setEnabled} />
      </div>
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-2.5 mb-2.5">
        <Field label={t.sso.issuerUrl}>
          <input
            className="font-mono"
            value={issuer}
            onChange={(e) => setIssuer(e.target.value)}
            placeholder="https://idp.example.com"
          />
        </Field>
        <Field label={t.sso.clientId}>
          <input
            className="font-mono"
            value={clientId}
            onChange={(e) => setClientId(e.target.value)}
            placeholder="relayx-console"
          />
        </Field>
        <Field label={t.sso.jwksEndpoint}>
          <input
            className="font-mono"
            value={jwksEndpoint}
            onChange={(e) => setJwksEndpoint(e.target.value)}
            placeholder="https://idp.example.com/.well-known/jwks.json"
          />
        </Field>
        <Field label={t.sso.authorizationEndpoint}>
          <input className="font-mono" value={authorizationEndpoint} onChange={(e) => setAuthorizationEndpoint(e.target.value)} placeholder="https://idp.example.com/authorize" />
        </Field>
        <Field label={t.sso.tokenEndpoint}>
          <input className="font-mono" value={tokenEndpoint} onChange={(e) => setTokenEndpoint(e.target.value)} placeholder="https://idp.example.com/token" />
        </Field>
        <Field label={t.sso.clientSecret}>
          <input
            type="password"
            autoComplete="new-password"
            value={clientSecret}
            onChange={(e) => setClientSecret(e.target.value)}
            placeholder={config.has_client_secret ? t.sso.keepClientSecret : ''}
          />
        </Field>
      </div>
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-[1.4fr_1fr_140px_150px_auto] gap-2.5 items-end mb-4">
        <Field label={t.sso.redirectUri}>
          <input
            className="font-mono"
            value={redirectUri}
            onChange={(e) => setRedirectUri(e.target.value)}
            placeholder="http://127.0.0.1:18083/api/v5/sso/oidc/callback"
          />
        </Field>
        <Field label={t.sso.scopes}>
          <input className="font-mono" value={scopes} onChange={(e) => setScopes(e.target.value)} />
        </Field>
        <Field label={t.sso.roleClaim}>
          <input className="font-mono" value={roleClaim} onChange={(e) => setRoleClaim(e.target.value)} />
        </Field>
        <Field label={t.sso.defaultRole}>
          <select value={defaultRole} onChange={(e) => setDefaultRole(e.target.value)}>
            <option value="viewer">viewer</option>
            <option value="auditor">auditor</option>
            <option value="operator">operator</option>
            <option value="administrator">administrator</option>
          </select>
        </Field>
        <button type="button" disabled={!loaded || saving} className="btn btn-primary" onClick={save}>
          {t.sso.saveOidc}
        </button>
      </div>
      <pre className="code-box">{fmtJson(config)}</pre>
    </Panel>
  );
}
