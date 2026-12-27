import { useEffect, useRef, useState } from 'react';
import { X } from 'lucide-react';
import { api, getAuthState, setBasicAuth, setJwtAuth } from '../lib/api';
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
  const [password, setPassword] = useState('public');
  const [appId, setAppId] = useState('');
  const [secretKey, setSecretKey] = useState('');

  useEffect(() => {
    const dlg = ref.current;
    if (!dlg) return;
    if (open) {
      setMode(getAuthState().mode === 'basic' ? 'basic' : 'jwt');
      if (!dlg.open) dlg.showModal();
    } else if (dlg.open) {
      dlg.close();
    }
  }, [open]);

  const onSubmit = async () => {
    if (mode === 'jwt') {
      try {
        const res = await api<{ token: string; username?: string; role?: string }>('/api/v5/login', {
          method: 'POST',
          silentAuth: true,
          body: JSON.stringify({ username: username.trim(), password }),
        });
        setJwtAuth(res.token, res.username || username.trim(), res.role);
        notify(`Authenticated as ${res.username || username.trim()}`);
        onAuthChanged();
        onClose();
      } catch (err) {
        notify(err instanceof Error ? err.message : 'Login failed', 'error');
      }
    } else {
      if (!appId.trim() || !secretKey.trim()) {
        notify('Enter both App ID and Secret key', 'error');
        return;
      }
      setBasicAuth(appId.trim(), secretKey.trim());
      notify(`Using API key ${appId.trim()}`);
      onAuthChanged();
      onClose();
    }
  };

  const handleSignOut = async () => {
    onClose();
    onSignOut();
  };

  return (
    <dialog
      ref={ref}
      className="native-dialog native-modal"
      aria-labelledby="auth-dialog-heading"
      onCancel={(e) => {
        e.preventDefault();
        onClose();
      }}
      onClick={(e) => {
        if (e.target === ref.current) onClose();
      }}
    >
      {open ? (
        <div>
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
              onChange={setMode}
              options={[
                { value: 'jwt', label: t.dialogs.authJwtTab },
                { value: 'basic', label: t.dialogs.authBasicTab },
              ]}
            />
            {mode === 'jwt' ? (
              <>
                <p className="t-sm text-ink-2">{t.dialogs.authJwtHint}</p>
                <Field label={t.login.username}>
                  <input value={username} onChange={(e) => setUsername(e.target.value)} autoComplete="username" />
                </Field>
                <Field label={t.login.password}>
                  <input
                    type="password"
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    autoComplete="current-password"
                  />
                </Field>
              </>
            ) : (
              <>
                <p className="t-sm text-ink-2">{t.dialogs.authBasicHint}</p>
                <Field label={t.login.appId}>
                  <input className="font-mono" value={appId} onChange={(e) => setAppId(e.target.value)} placeholder="app_id" />
                </Field>
                <Field label={t.login.secretKey}>
                  <input
                    className="font-mono"
                    type="password"
                    value={secretKey}
                    onChange={(e) => setSecretKey(e.target.value)}
                    placeholder="secret_key"
                  />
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
            <button type="button" className="btn btn-primary" onClick={onSubmit}>
              {mode === 'jwt' ? t.login.signIn : t.dialogs.authUseApiKey}
            </button>
          </div>
        </div>
      ) : null}
    </dialog>
  );
}
