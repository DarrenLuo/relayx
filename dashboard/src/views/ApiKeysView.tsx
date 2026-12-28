import { useCallback, useState } from 'react';
import { api, usePoll } from '../lib/api';
import { encPath } from '../lib/format';
import { useI18n } from '../lib/i18n';
import type { ApiKeyInfo, DashboardUser, Paginated } from '../types/api';
import { useConfirm } from '../components/ConfirmDialog';
import { CopyButton } from '../components/CopyButton';
import { EmptyState } from '../components/EmptyState';
import { useToast } from '../components/Toast';
import { Field, Panel, SectionHead, StatusTag } from '../components/UiPrimitives';

interface ApiKeysViewProps {
  pollMs: number;
  refreshSeq: number;
}

export function ApiKeysView({ pollMs, refreshSeq }: ApiKeysViewProps) {
  const { t } = useI18n();
  const [keys, setKeys] = useState<ApiKeyInfo[]>([]);
  const [dashUsers, setDashUsers] = useState<DashboardUser[]>([]);
  const [createdSecret, setCreatedSecret] = useState<{ appId: string; secret: string; role: string } | null>(null);

  const [akName, setAkName] = useState('');
  const [akRole, setAkRole] = useState('administrator');
  const [akDesc, setAkDesc] = useState('');

  const [pwdUser, setPwdUser] = useState('admin');
  const [pwdOld, setPwdOld] = useState('');
  const [pwdNew, setPwdNew] = useState('');

  const confirm = useConfirm();
  const notify = useToast();

  const load = useCallback(async (signal?: AbortSignal) => {
    const [kRes, uRes] = await Promise.all([
      api<Paginated<ApiKeyInfo>>('/api/v5/api_keys', { signal }),
      api<Paginated<DashboardUser>>('/api/v5/users', { signal }),
    ]);
    setKeys(kRes.data || []);
    setDashUsers(uRes.data || []);
  }, []);

  const reload = usePoll(load, pollMs, true, refreshSeq);

  const generateKey = async () => {
    setCreatedSecret(null);
    try {
      const res = await api<ApiKeyInfo>('/api/v5/api_keys', {
        method: 'POST',
        body: JSON.stringify({ name: akName.trim(), role: akRole, desc: akDesc.trim() }),
      });
      setCreatedSecret({
        appId: res.app_id || res.api_key || '',
        secret: res.secret_key || res.api_secret || '',
        role: res.role || akRole,
      });
      setAkName('');
      setAkDesc('');
      notify(t.apiKeys.keyGenerated);
      reload();
    } catch (err) {
      if (err instanceof DOMException && err.name === 'AbortError') return;
      notify(err instanceof Error ? err.message : t.apiKeys.opFail, 'error');
    }
  };

  const toggleKey = async (k: ApiKeyInfo) => {
    try {
      await api(`/api/v5/api_keys/${encPath(k.name)}`, {
        method: 'PUT',
        body: JSON.stringify({ enable: !k.enable }),
      });
      const state = k.enable ? t.common.disabled : t.common.enabled;
      notify(t.apiKeys.keyToggled.replace('{name}', k.name).replace('{state}', state));
      reload();
    } catch (err) {
      notify(err instanceof Error ? err.message : t.apiKeys.opFail, 'error');
    }
  };

  const deleteKey = async (name: string) => {
    const ok = await confirm({
      title: t.apiKeys.deleteTitle,
      message: t.apiKeys.deleteMsg.replace('{name}', name),
      confirmLabel: t.apiKeys.deleteConfirm,
      danger: true,
    });
    if (!ok) return;
    try {
      await api(`/api/v5/api_keys/${encPath(name)}`, { method: 'DELETE' });
      notify(t.apiKeys.keyDeleted);
      reload();
    } catch (err) {
      notify(err instanceof Error ? err.message : t.apiKeys.opFail, 'error');
    }
  };

  const changePwd = async () => {
    try {
      const target = pwdUser.trim() || 'admin';
      await api(`/api/v5/users/${encPath(target)}/change_pwd`, {
        method: 'PUT',
        body: JSON.stringify({ old_pwd: pwdOld, new_pwd: pwdNew }),
      });
      setPwdOld('');
      setPwdNew('');
      notify(t.apiKeys.pwdUpdated);
    } catch (err) {
      notify(err instanceof Error ? err.message : t.apiKeys.opFail, 'error');
    }
  };

  return (
    <div className="flex flex-col gap-5">
      <SectionHead
        title={t.apiKeys.title}
        subtitle={t.apiKeys.subtitle}
        actions={
          <button type="button" className="btn" onClick={reload}>
            {t.common.refresh}
          </button>
        }
      />

      <Panel title={t.apiKeys.panelTitle} subtitle={t.apiKeys.panelSub}>
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-[1fr_210px_1.4fr_auto] gap-2.5 items-end mb-4">
          <Field label={t.apiKeys.keyName}>
            <input className="font-mono" value={akName} onChange={(e) => setAkName(e.target.value)} placeholder="prometheus-reader" />
          </Field>
          <Field label={t.apiKeys.rbacRole}>
            <select value={akRole} onChange={(e) => setAkRole(e.target.value)}>
              <option value="administrator">{t.apiKeys.roleAdmin}</option>
              <option value="operator">{t.apiKeys.roleOperator}</option>
              <option value="viewer">{t.apiKeys.roleViewer}</option>
              <option value="auditor">{t.apiKeys.roleAuditor}</option>
              <option value="read_only">{t.apiKeys.roleLegacy}</option>
            </select>
          </Field>
          <Field label={t.common.description}>
            <input value={akDesc} onChange={(e) => setAkDesc(e.target.value)} placeholder={t.apiKeys.descPlaceholder} />
          </Field>
          <button type="button" className="btn btn-primary" onClick={generateKey}>
            {t.apiKeys.generateKey}
          </button>
        </div>

        {createdSecret ? (
          <div className="mb-4">
            <pre className="code-box">{`${t.apiKeys.secretNotice}\napp_id:     ${createdSecret.appId}\nsecret_key: ${createdSecret.secret}\nrole:       ${createdSecret.role}`}</pre>
            <div className="flex gap-2 mt-2">
              <CopyButton
                value={`${createdSecret.appId}:${createdSecret.secret}`}
                label={t.apiKeys.copyPair}
                toastMessage={t.apiKeys.pairCopied}
              />
              <button type="button" className="btn btn-subtle" onClick={() => setCreatedSecret(null)}>
                {t.common.close}
              </button>
            </div>
          </div>
        ) : null}

        {keys.length ? (
          <div className="overflow-x-auto">
            <table className="data-table">
              <thead>
                <tr>
                  <th scope="col">{t.common.name}</th>
                  <th scope="col">{t.apiKeys.colAppId}</th>
                  <th scope="col">{t.overview.colRole}</th>
                  <th scope="col">{t.common.status}</th>
                  <th scope="col">{t.common.description}</th>
                  <th scope="col">{t.common.actions}</th>
                </tr>
              </thead>
              <tbody>
                {keys.map((k) => (
                  <tr key={k.name}>
                    <td className="font-semibold">{k.name}</td>
                    <td className="font-mono">{k.app_id || k.api_key}</td>
                    <td className="font-mono">{k.role || 'administrator'}</td>
                    <td>
                      <StatusTag label={k.enable ? t.common.enabled : t.common.disabled} tone={k.enable ? 'ok' : 'warn'} />
                    </td>
                    <td>{k.desc || '-'}</td>
                    <td>
                      <div className="inline-flex gap-1.5">
                        <button type="button" className="btn" onClick={() => toggleKey(k)}>
                          {k.enable ? t.common.disable : t.common.enable}
                        </button>
                        <button type="button" className="btn btn-danger" onClick={() => deleteKey(k.name)}>
                          {t.common.delete}
                        </button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <EmptyState title={t.apiKeys.noKeys} />
        )}
      </Panel>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <Panel title={t.apiKeys.changePwdTitle} subtitle="PUT /api/v5/users/{username}/change_pwd">
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-2.5 mb-3">
            <Field label={t.login.username}>
              <input className="font-mono" value={pwdUser} onChange={(e) => setPwdUser(e.target.value)} />
            </Field>
            <Field label={t.apiKeys.currentPwd}>
              <input type="password" value={pwdOld} onChange={(e) => setPwdOld(e.target.value)} placeholder={t.apiKeys.currentPwd} />
            </Field>
            <Field label={t.apiKeys.newPwd}>
              <input type="password" value={pwdNew} onChange={(e) => setPwdNew(e.target.value)} placeholder={t.apiKeys.newPwdPlaceholder} />
            </Field>
          </div>
          <button type="button" className="btn btn-primary" onClick={changePwd}>
            {t.apiKeys.updatePwd}
          </button>
        </Panel>

        <Panel title={t.apiKeys.adminsTitle} subtitle="GET /api/v5/users">
          {dashUsers.length ? (
            <div className="overflow-x-auto">
              <table className="data-table">
                <thead>
                  <tr>
                    <th scope="col">{t.login.username}</th>
                    <th scope="col">{t.overview.colRole}</th>
                    <th scope="col">{t.common.description}</th>
                  </tr>
                </thead>
                <tbody>
                  {dashUsers.map((u) => (
                    <tr key={u.username}>
                      <td className="font-mono font-semibold">{u.username}</td>
                      <td>{u.role}</td>
                      <td>{u.description || '-'}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : (
            <EmptyState title={t.apiKeys.noUsers} />
          )}
        </Panel>
      </div>
    </div>
  );
}
