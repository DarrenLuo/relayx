import { useEffect, useRef, useState, type FormEvent } from 'react';
import { Eye, EyeOff, X } from 'lucide-react';
import { api, getAuthState, signInWithApiKey, setJwtAuth } from '../lib/api';
import { useI18n } from '../lib/i18n';
import { SegmentedControl } from './SegmentedControl';
import { Field } from './UiPrimitives';
import { useToast } from './Toast';

interface AuthDialogProps {
  open: boolean;
  onClose: () => void;
  onAuthChanged: () => void;
  onSignOut: () => void;
}

export function AuthDialog({ open, onClose, onAuthChanged, onSignOut }: AuthDialogProps) {
  const { t } = useI18n();
  const ref = useRef<HTMLDialogElement | null>(null);
  const notify = useToast();
  const [mode, setMode] = useState<'jwt' | 'basic'>('jwt');
  const [username, setUsername] = useState('admin');
  const [password, setPassword] = useState('');
  const [showPwd, setShowPwd] = useState(false);
  const [busy, setBusy] = useState(false);
  const request = useRef<AbortController | null>(null);
  const [appId, setAppId] = useState('');
  const [secretKey, setSecretKey] = useState('');
  const [showSecret, setShowSecret] = useState(false);

  useEffect(() => {
    const dlg = ref.current;
    if (!dlg) return;
    if (open) {
      setMode(getAuthState().mode === 'basic' ? 'basic' : 'jwt');
      if (!dlg.open) dlg.showModal();
    } else {
      setPassword('');
      setSecretKey('');
      setShowPwd(false);
      setShowSecret(false);
      setBusy(false);
      dlg.close();
    }
    return () => request.current?.abort();
  }, [open]);

  const onSubmit = async (event: FormEvent) => {
    event.preventDefault();
    if (busy) return;
    setBusy(true);
    const ctrl = new AbortController();
    request.current = ctrl;
    try {
      if (mode === 'jwt') {
        const res = await api<{ token: string; username?: string; role?: string }>('/api/v5/login', {
          method: 'POST',
          signal: ctrl.signal,
          silentAuth: true,
          body: JSON.stringify({ username: username.trim(), password }),
        });
        setJwtAuth(res.token, res.username || username.trim(), res.role);
        notify(`Authenticated as ${res.username || username.trim()}`);
      } else {
        await signInWithApiKey(appId.trim(), secretKey.trim(), ctrl.signal);
        notify(`Using API key ${appId.trim()}`);
      }
      setPassword('');
      setSecretKey('');
      onAuthChanged();
      onClose();
    } catch (err) {
      if (!ctrl.signal.aborted) notify(err instanceof Error ? err.message : 'Login failed', 'error');
    } finally {
      setBusy(false);
    }
  };

  const handleSignOut = async () => {
    onClose();
    onSignOut();
  };

  return (
    <dialog
      ref={ref}
      {...({ closedby: 'any' } as Record<string, string>)}
      className="native-dialog native-modal"
      aria-labelledby="auth-dialog-heading"
      onClose={(e) => {
        if (open && e.target === e.currentTarget && !e.currentTarget.open) onClose();
      }}
      onCancel={(e) => {
        e.preventDefault();
        onClose();
      }}
      onClick={(e) => {
        const dlg = ref.current;
        if (!dlg || e.target !== dlg || 'closedBy' in HTMLDialogElement.prototype) return;
        const rect = dlg.getBoundingClientRect();
        const inside = rect.top <= e.clientY && e.clientY <= rect.bottom && rect.left <= e.clientX && e.clientX <= rect.right;
        if (!inside) onClose();
      }}
    >
      {open ? (
        <form onSubmit={onSubmit} aria-busy={busy}>
          <div className="flex items-center justify-between px-5 py-4 border-b border-line">
            <h2 id="auth-dialog-heading" className="t-heading font-semibold text-ink-1">
              {t.dialogs.authTitle}
            </h2>
            <button type="button" className="btn btn-ghost px-2 py-1" onClick={onClose} aria-label={t.common.close}>
              <X className="w-4 h-4" />
            </button>
          </div>
          <div className="p-5 flex flex-col gap-4">
            <SegmentedControl
              ariaLabel={t.dialogs.authModeAria}
              value={mode}
              onChange={(m) => {
                setMode(m);
                setShowPwd(false);
                setShowSecret(false);
              }}
              options={[
                { value: 'jwt', label: t.dialogs.authJwtTab },
                { value: 'basic', label: t.dialogs.authBasicTab },
              ]}
            />
            {mode === 'jwt' ? (
              <>
                <p className="t-sm text-ink-2">{t.dialogs.authJwtHint}</p>
                <Field label={t.login.username}>
                  <input
                    value={username}
                    onChange={(e) => setUsername(e.target.value)}
                    autoComplete="username"
                    autoCorrect="off"
                    autoCapitalize="none"
                    spellCheck={false}
                  />
                </Field>
                <Field label={t.login.password}>
                  <div className="relative flex items-center">
                    <input
                      type={showPwd ? 'text' : 'password'}
                      value={password}
                      onChange={(e) => setPassword(e.target.value)}
                      autoComplete="current-password"
                      placeholder={t.login.passwordPlaceholder}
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
              </>
            ) : (
              <>
                <p className="t-sm text-ink-2">{t.dialogs.authBasicHint}</p>
                <Field label={t.login.appId}>
                  <input
                    className="font-mono"
                    value={appId}
                    onChange={(e) => setAppId(e.target.value)}
                    placeholder="app_id"
                    autoCorrect="off"
                    autoCapitalize="none"
                    spellCheck={false}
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
              </>
            )}
          </div>
          <div className="flex justify-end gap-2 px-5 py-3 border-t border-line bg-subtle rounded-b-lg">
            <button type="button" className="btn btn-subtle" onClick={handleSignOut}>
              {t.topbar.signOut}
            </button>
            <button type="button" className="btn" onClick={onClose}>
              {t.common.cancel}
            </button>
            <button type="submit" className="btn btn-primary" disabled={busy}>
              {busy ? t.login.signingIn : mode === 'jwt' ? t.login.signIn : t.dialogs.authUseApiKey}
            </button>
          </div>
        </form>
      ) : null}
    </dialog>
  );
}
