import { useEffect, useState, type FormEvent } from 'react';
import { AlertTriangle, Building2, Eye, EyeOff, KeyRound, Lock, ShieldCheck } from 'lucide-react';
import { api, clearAuth, signInWithApiKey, setDevGuest, setJwtAuth } from '../lib/api';
import { useI18n } from '../lib/i18n';
import type { NodeStatus } from '../types/api';
import { SegmentedControl, type SegmentOption } from '../components/SegmentedControl';
import { Field } from '../components/UiPrimitives';
import { useToast } from '../components/Toast';

type LoginMode = 'jwt' | 'basic' | 'ldap';

interface LoginViewProps {
  status: NodeStatus | null;
  theme: 'light' | 'dark';
  onChangeTheme: (theme: 'light' | 'dark') => void;
  onAuthenticated: () => void;
}

export function LoginView({ status, theme, onChangeTheme, onAuthenticated }: LoginViewProps) {
  const { lang, setLang, t } = useI18n();
  const notify = useToast();
  const [mode, setMode] = useState<LoginMode>('jwt');
  const [username, setUsername] = useState('admin');
  const [password, setPassword] = useState('');
  const [ldapUser, setLdapUser] = useState('');
  const [ldapPwd, setLdapPwd] = useState('');
  const [showPwd, setShowPwd] = useState(false);

  const [appId, setAppId] = useState('');
  const [secretKey, setSecretKey] = useState('');
  const [showSecret, setShowSecret] = useState(false);

  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    const readError = () => {
      const [route, query] = window.location.hash.split('?');
      if (route !== '#login') return;
      const message = new URLSearchParams(query).get('sso_error');
      if (message === null) return;
      window.history.replaceState(null, '', '#login');
      setError(message.slice(0, 300) || 'Single sign-on failed.');
    };
    readError();
    window.addEventListener('hashchange', readError);
    return () => window.removeEventListener('hashchange', readError);
  }, []);

  const activeMode: LoginMode = mode === 'ldap' && !status?.ldap_sso_enabled ? 'jwt' : mode;
  const tabOptions: SegmentOption<LoginMode>[] = [
    { value: 'jwt', label: t.login.adminTab },
    { value: 'basic', label: t.login.apiKeyTab },
    ...(status?.ldap_sso_enabled ? [{ value: 'ldap' as const, label: t.login.ldapTab }] : []),
  ];

  const submitCredentials = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    const isLdap = activeMode === 'ldap';
    const userVal = (isLdap ? ldapUser : username).trim();
    const pwdVal = isLdap ? ldapPwd : password;
    if (!userVal || !pwdVal) {
      setError('Enter both username and password.');
      return;
    }
    setBusy(true);
    try {
      const endpoint = isLdap ? '/api/v5/sso/ldap/login' : '/api/v5/login';
      const res = await api<{ token: string; username?: string; role?: string }>(endpoint, {
        method: 'POST',
        silentAuth: true,
        body: JSON.stringify({ username: userVal, password: pwdVal }),
      });
      setJwtAuth(res.token, res.username || userVal, res.role);
      notify(`Signed in as ${res.username || userVal}`);
      onAuthenticated();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Invalid username or password.');
    } finally {
      setBusy(false);
    }
  };

  const submitApiKey = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    if (!appId.trim() || !secretKey.trim()) {
      setError('Enter both App ID and Secret key.');
      return;
    }
    setBusy(true);
    try {
      await signInWithApiKey(appId.trim(), secretKey.trim());
      notify(`Using API key ${appId.trim()}`);
      onAuthenticated();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'API key sign-in failed.');
    } finally {
      setBusy(false);
    }
  };

  const startOidcSso = async () => {
    setError(null);
    setBusy(true);
    try {
      const res = await api<{ authorize_url?: string }>('/api/v5/sso/oidc/login', { silentAuth: true });
      if (res.authorize_url) {
        window.location.assign(res.authorize_url);
      } else {
        setError('OIDC provider did not return an authorization URL.');
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'OIDC SSO initiation failed.');
    } finally {
      setBusy(false);
    }
  };

  const startSamlSso = async () => {
    setError(null);
    setBusy(true);
    try {
      const res = await api<{ redirect_url?: string }>('/api/v5/sso/saml/login', { silentAuth: true });
      if (res.redirect_url) {
        window.location.assign(res.redirect_url);
      } else {
        setError('SAML provider did not return a redirect URL.');
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'SAML 2.0 SSO initiation failed.');
    } finally {
      setBusy(false);
    }
  };

  const enterDevMode = () => {
    clearAuth();
    setDevGuest(true);
    notify('Continuing in unauthenticated dev mode');
    onAuthenticated();
  };

  const hasRedirectSso = Boolean(status?.sso_enabled || status?.saml_enabled);
  const isLdap = activeMode === 'ldap';

  return (
    <div className="min-h-screen flex flex-col bg-canvas text-ink-1">
      <header className="h-[54px] px-3 sm:px-6 flex items-center justify-between gap-2 border-b border-line bg-surface">
        <div className="flex items-center gap-2.5 min-w-0">
          <div className="w-7 h-7 rounded-md bg-accent text-accent-ink grid place-items-center font-bold t-sm shrink-0">
            RX
          </div>
          <span className="t-heading font-bold text-ink-1 truncate">RelayX</span>
        </div>

        <div className="flex items-center gap-1.5 sm:gap-2 shrink-0">
          <SegmentedControl
            ariaLabel={t.topbar.switchLang}
            value={lang}
            onChange={setLang}
            options={[
              { value: 'en', label: 'EN' },
              { value: 'zh', label: '中文' },
            ]}
          />
          <SegmentedControl
            ariaLabel={t.topbar.themeAria}
            value={theme}
            onChange={onChangeTheme}
            options={[
              { value: 'light', label: t.topbar.light },
              { value: 'dark', label: t.topbar.dark },
            ]}
          />
        </div>
      </header>

      <main className="flex-1 flex items-center justify-center p-4 sm:p-6">
        <div className="w-full max-w-[440px] bg-surface border border-line rounded-lg p-5 sm:p-7">
          <h1 className="t-display font-bold text-ink-1">{t.login.title}</h1>
          <p className="t-sm text-ink-2 mt-1.5 font-mono break-all">
            {status ? `${status.node} | ${status.role} | v${status.version}` : t.login.connecting}
          </p>

          <div className="mt-5 mb-5 overflow-x-auto max-w-full">
            <SegmentedControl
              ariaLabel={t.login.methodAria}
              value={activeMode}
              onChange={(m) => {
                setMode(m);
                setError(null);
                setShowPwd(false);
              }}
              options={tabOptions}
            />
          </div>

          {error ? (
            <div role="alert" className="callout-danger mb-4 t-sm flex items-start gap-2 break-words">
              <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" aria-hidden="true" />
              <span>{error}</span>
            </div>
          ) : null}

          {activeMode === 'basic' ? (
            <form onSubmit={submitApiKey} className="flex flex-col gap-4">
              <Field label={t.login.appId}>
                <input
                  className="font-mono"
                  value={appId}
                  onChange={(e) => setAppId(e.target.value)}
                  placeholder="app_id"
                  autoCorrect="off"
                  autoCapitalize="none"
                  spellCheck={false}
                  autoFocus
                />
              </Field>
              <Field label={t.login.secretKey}>
                <div className="relative flex items-center">
                  <input
                    className="font-mono !pr-10"
                    type={showSecret ? 'text' : 'password'}
                    value={secretKey}
                    onChange={(e) => setSecretKey(e.target.value)}
                    placeholder="secret_key"
                  />
                  <button
                    type="button"
                    onClick={() => setShowSecret((v) => !v)}
                    aria-pressed={showSecret}
                    aria-label={showSecret ? t.login.hideSecret : t.login.showSecret}
                    className="absolute right-2 p-1 text-ink-2 hover:text-ink-1 cursor-pointer"
                  >
                    {showSecret ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                  </button>
                </div>
              </Field>
              <button type="submit" disabled={busy} className="btn btn-primary w-full py-2">
                <KeyRound className="w-4 h-4" />
                <span>{busy ? t.login.signingIn : t.login.continueApiKey}</span>
              </button>
            </form>
          ) : (
            <form onSubmit={submitCredentials} className="flex flex-col gap-4">
              <Field label={t.login.username}>
                <input
                  value={isLdap ? ldapUser : username}
                  onChange={(e) => (isLdap ? setLdapUser(e.target.value) : setUsername(e.target.value))}
                  placeholder={isLdap ? t.login.ldapUsernamePlaceholder : 'admin'}
                  autoComplete="username"
                  autoCorrect="off"
                  autoCapitalize="none"
                  spellCheck={false}
                  autoFocus
                />
              </Field>
              <Field label={t.login.password}>
                <div className="relative flex items-center">
                  <input
                    type={showPwd ? 'text' : 'password'}
                    value={isLdap ? ldapPwd : password}
                    onChange={(e) => (isLdap ? setLdapPwd(e.target.value) : setPassword(e.target.value))}
                    placeholder={t.login.passwordPlaceholder}
                    autoComplete="current-password"
                    className="!pr-10"
                  />
                  <button
                    type="button"
                    onClick={() => setShowPwd((v) => !v)}
                    aria-pressed={showPwd}
                    aria-label={showPwd ? t.login.hidePassword : t.login.showPassword}
                    className="absolute right-2 p-1 text-ink-2 hover:text-ink-1 cursor-pointer"
                  >
                    {showPwd ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                  </button>
                </div>
              </Field>
              <button type="submit" disabled={busy} className="btn btn-primary w-full py-2">
                {isLdap ? <Building2 className="w-4 h-4" /> : <Lock className="w-4 h-4" />}
                <span>{busy ? t.login.signingIn : isLdap ? t.login.signInLdap : t.login.signIn}</span>
              </button>
              <p className="t-sm text-ink-2">{isLdap ? t.login.ldapHint : t.login.defaultCreds}</p>
            </form>
          )}

          {hasRedirectSso ? (
            <div className="mt-4 pt-4 border-t border-line flex flex-col gap-2">
              {status?.sso_enabled ? (
                <button type="button" disabled={busy} className="btn w-full py-2" onClick={startOidcSso}>
                  <ShieldCheck className="w-4 h-4" />
                  <span>{t.login.signInSso}</span>
                </button>
              ) : null}
              {status?.saml_enabled ? (
                <button type="button" disabled={busy} className="btn w-full py-2" onClick={startSamlSso}>
                  <ShieldCheck className="w-4 h-4" />
                  <span>{t.login.signInSaml}</span>
                </button>
              ) : null}
            </div>
          ) : null}

          <div className="mt-5 pt-4 border-t border-line flex flex-wrap items-center justify-between gap-2">
            {status?.auth_enforced === false ? (
              <>
                <span className="t-sm text-ink-2">{t.login.authDisabled}</span>
                <button type="button" disabled={busy} className="btn btn-subtle" onClick={enterDevMode}>
                  {t.login.continueDev}
                </button>
              </>
            ) : (
              <span className="t-sm text-ink-2">
                {status?.auth_enforced ? t.login.authEnforced : t.login.checkingPolicy}
              </span>
            )}
          </div>
        </div>
      </main>
    </div>
  );
}
