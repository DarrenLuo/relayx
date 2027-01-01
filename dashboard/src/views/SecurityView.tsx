import { useCallback, useState } from 'react';
import { api, usePoll } from '../lib/api';
import { encPath } from '../lib/format';
import { useI18n } from '../lib/i18n';
import type { AclRule, AuthUser, BannedEntry, ChainSourceInfo, Paginated } from '../types/api';
import { useConfirm } from '../components/ConfirmDialog';
import { EmptyState } from '../components/EmptyState';
import { SegmentedControl } from '../components/SegmentedControl';
import { useToast } from '../components/Toast';
import { Field, Panel, SectionHead } from '../components/UiPrimitives';
import { AclPanel } from './security/AclPanel';
import { AuthChainsPanel } from './security/AuthChainsPanel';
import { KmsVaultPanel } from './security/KmsVaultPanel';

interface SecurityViewProps {
  pollMs: number;
  refreshSeq: number;
}

export function SecurityView({ pollMs, refreshSeq }: SecurityViewProps) {
  const { t } = useI18n();
  const [tab, setTab] = useState<'chains' | 'users' | 'kms'>('chains');
  const [authnSources, setAuthnSources] = useState<ChainSourceInfo[]>([]);
  const [authzSources, setAuthzSources] = useState<ChainSourceInfo[]>([]);
  const [users, setUsers] = useState<AuthUser[]>([]);
  const [acls, setAcls] = useState<AclRule[]>([]);
  const [banned, setBanned] = useState<BannedEntry[]>([]);

  const [uName, setUName] = useState('');
  const [uPass, setUPass] = useState('');
  const [uSuper, setUSuper] = useState('false');

  const [bAs, setBAs] = useState('clientid');
  const [bWho, setBWho] = useState('');
  const [bReason, setBReason] = useState('');

  const confirm = useConfirm();
  const notify = useToast();

  const load = useCallback(async (signal: AbortSignal) => {
    if (tab === 'chains') {
      const [authn, authz] = await Promise.all([
        api<Paginated<ChainSourceInfo>>('/api/v5/authentication', { signal }),
        api<Paginated<ChainSourceInfo>>('/api/v5/authorization/sources', { signal }),
      ]);
      setAuthnSources(authn.data);
      setAuthzSources(authz.data);
    } else if (tab === 'users') {
      const [accounts, rules, bans] = await Promise.all([
        api<Paginated<AuthUser>>('/api/v5/authentication/users', { signal }),
        api<Paginated<AclRule>>('/api/v5/authorization/rules', { signal }),
        api<Paginated<BannedEntry>>('/api/v5/banned', { signal }),
      ]);
      setUsers(accounts.data);
      setAcls(rules.data);
      setBanned(bans.data);
    }
  }, [tab]);

  const reload = usePoll(load, pollMs, tab !== 'kms', `${refreshSeq}:${tab}`);

  const createUser = async () => {
    try {
      await api('/api/v5/authentication/users', {
        method: 'POST',
        body: JSON.stringify({ user_id: uName.trim(), password: uPass, is_superuser: uSuper === 'true' }),
      });
      setUName('');
      setUPass('');
      notify('MQTT user added');
      reload();
    } catch (err) {
      notify(err instanceof Error ? err.message : 'Add user failed', 'error');
    }
  };

  const deleteUser = async (userId: string) => {
    const ok = await confirm({
      title: t.security.deleteUserTitle,
      message: `${t.common.delete} "${userId}"?`,
      confirmLabel: t.common.delete,
      danger: true,
    });
    if (!ok) return;
    try {
      await api(`/api/v5/authentication/users/${encPath(userId)}`, { method: 'DELETE' });
      notify('User deleted');
      reload();
    } catch (err) {
      notify(err instanceof Error ? err.message : 'Delete failed', 'error');
    }
  };

  const createBan = async () => {
    try {
      await api('/api/v5/banned', {
        method: 'POST',
        body: JSON.stringify({ as: bAs, who: bWho.trim(), reason: bReason.trim() }),
      });
      setBWho('');
      setBReason('');
      notify('Ban entry added');
      reload();
    } catch (err) {
      notify(err instanceof Error ? err.message : 'Ban failed', 'error');
    }
  };

  const unban = async (entry: BannedEntry) => {
    try {
      await api(`/api/v5/banned/${encPath(entry.as_type)}/${encPath(entry.who)}`, { method: 'DELETE' });
      notify('Entry unbanned');
      reload();
    } catch (err) {
      notify(err instanceof Error ? err.message : 'Unban failed', 'error');
    }
  };

  return (
    <div className="flex flex-col gap-5">
      <SectionHead
        title={t.security.title}
        subtitle={t.security.subtitle}
        actions={
          <>
            <SegmentedControl
              ariaLabel={t.security.sectionAria}
              value={tab}
              onChange={setTab}
              options={[
                { value: 'chains', label: t.security.chainsTab },
                { value: 'users', label: t.security.usersAclTab },
                { value: 'kms', label: t.security.kmsTab },
              ]}
            />
            <button type="button" className="btn" onClick={reload}>
              {t.common.refresh}
            </button>
          </>
        }
      />

      {tab === 'chains' ? (
        <AuthChainsPanel authnSources={authnSources} authzSources={authzSources} onChanged={reload} />
      ) : tab === 'kms' ? (
        <KmsVaultPanel pollMs={pollMs} refreshSeq={refreshSeq} />
      ) : (
        <>
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            <Panel title={t.security.builtinUsersTitle} subtitle={t.security.builtinUsersSub}>
              <div className="grid grid-cols-1 sm:grid-cols-[1fr_1fr_115px_auto] gap-2.5 items-end mb-4">
                <Field label={t.security.username}>
                  <input className="font-mono" value={uName} onChange={(e) => setUName(e.target.value)} placeholder="device01" />
                </Field>
                <Field label={t.security.password}>
                  <input type="password" value={uPass} onChange={(e) => setUPass(e.target.value)} placeholder={t.login.passwordPlaceholder} />
                </Field>
                <Field label={t.security.privilege}>
                  <select value={uSuper} onChange={(e) => setUSuper(e.target.value)}>
                    <option value="false">{t.security.standard}</option>
                    <option value="true">{t.security.superuser}</option>
                  </select>
                </Field>
                <button type="button" className="btn btn-primary" onClick={createUser}>
                  {t.common.add}
                </button>
              </div>
              {users.length ? (
                <div className="overflow-x-auto">
                  <table className="data-table">
                    <thead>
                      <tr>
                        <th scope="col">{t.security.userId}</th>
                        <th scope="col">{t.security.superuser}</th>
                        <th scope="col">{t.common.actions}</th>
                      </tr>
                    </thead>
                    <tbody>
                      {users.map((u) => (
                        <tr key={u.user_id}>
                          <td className="font-mono">{u.user_id}</td>
                          <td>{u.is_superuser ? t.common.yes : t.common.no}</td>
                          <td>
                            <button type="button" className="btn btn-danger" onClick={() => deleteUser(u.user_id)}>
                              {t.common.delete}
                            </button>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              ) : (
                <EmptyState title={t.security.noUsers} />
              )}
            </Panel>

            <Panel title={t.security.bannedTitle} subtitle={t.security.bannedSub}>
              <div className="grid grid-cols-1 sm:grid-cols-[130px_1fr_1fr_auto] gap-2.5 items-end mb-4">
                <Field label={t.security.target}>
                  <select value={bAs} onChange={(e) => setBAs(e.target.value)}>
                    <option value="clientid">clientid</option>
                    <option value="username">username</option>
                    <option value="peerhost">peerhost</option>
                    <option value="peerhost_net">peerhost_net</option>
                  </select>
                </Field>
                <Field label={t.security.identifier}>
                  <input className="font-mono" value={bWho} onChange={(e) => setBWho(e.target.value)} placeholder="rogue-dev / 10.0.0.0/24" />
                </Field>
                <Field label={t.security.reason}>
                  <input value={bReason} onChange={(e) => setBReason(e.target.value)} placeholder="Abuse" />
                </Field>
                <button type="button" className="btn btn-danger" onClick={createBan}>
                  {t.security.ban}
                </button>
              </div>
              {banned.length ? (
                <div className="overflow-x-auto">
                  <table className="data-table">
                    <thead>
                      <tr>
                        <th scope="col">{t.common.type}</th>
                        <th scope="col">{t.security.who}</th>
                        <th scope="col">{t.security.reason}</th>
                        <th scope="col">{t.common.actions}</th>
                      </tr>
                    </thead>
                    <tbody>
                      {banned.map((b) => (
                        <tr key={`${b.as_type}:${b.who}`}>
                          <td>{b.as_type}</td>
                          <td className="font-mono">{b.who}</td>
                          <td>{b.reason || '-'}</td>
                          <td>
                            <button type="button" className="btn" onClick={() => unban(b)}>
                              {t.security.unban}
                            </button>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              ) : (
                <EmptyState title={t.security.noBanned} />
              )}
            </Panel>
          </div>
          <AclPanel acls={acls} onChanged={reload} />
        </>
      )}
    </div>
  );
}
