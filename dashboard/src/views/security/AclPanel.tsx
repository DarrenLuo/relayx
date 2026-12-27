import { useState } from 'react';
import { api } from '../../lib/api';
import { encPath } from '../../lib/format';
import { useI18n } from '../../lib/i18n';
import type { AclRule } from '../../types/api';
import { useConfirm } from '../../components/ConfirmDialog';
import { EmptyState } from '../../components/EmptyState';
import { useToast } from '../../components/Toast';
import { Field, Panel, StatusTag } from '../../components/UiPrimitives';

interface AclPanelProps {
  acls: AclRule[];
  onChanged: () => void;
}

export function AclPanel({ acls, onChanged }: AclPanelProps) {
  const { t } = useI18n();
  const [aId, setAId] = useState('');
  const [aPerm, setAPerm] = useState('allow');
  const [aAct, setAAct] = useState('all');
  const [aTopic, setATopic] = useState('');
  const confirm = useConfirm();
  const notify = useToast();

  const createAcl = async () => {
    try {
      await api('/api/v5/authorization/rules', {
        method: 'POST',
        body: JSON.stringify({ id: aId.trim(), permission: aPerm, action: aAct, topic: aTopic.trim() }),
      });
      setAId('');
      setATopic('');
      notify(t.security.aclAdded);
      onChanged();
    } catch (err) {
      notify(err instanceof Error ? err.message : t.security.opFail, 'error');
    }
  };

  const deleteAcl = async (id: string) => {
    const ok = await confirm({
      title: t.security.deleteAclTitle,
      message: t.security.deleteAclMsg.replace('{id}', id),
      confirmLabel: t.common.delete,
      danger: true,
    });
    if (!ok) return;
    try {
      await api(`/api/v5/authorization/rules/${encPath(id)}`, { method: 'DELETE' });
      notify(t.security.aclDeleted);
      onChanged();
    } catch (err) {
      notify(err instanceof Error ? err.message : t.security.opFail, 'error');
    }
  };

  const permLabel = (p: string) => (p === 'allow' ? t.security.permAllow : p === 'deny' ? t.security.permDeny : p);
  const actLabel = (a: string) =>
    a === 'all' ? t.common.all : a === 'publish' ? t.security.actPublish : a === 'subscribe' ? t.security.actSubscribe : a;

  return (
    <Panel title={t.security.aclTitle} subtitle={t.security.aclSub}>
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-[1fr_140px_150px_1.8fr_auto] gap-2.5 items-end mb-4">
        <Field label={t.security.ruleId}>
          <input className="font-mono" value={aId} onChange={(e) => setAId(e.target.value)} placeholder="acl1" />
        </Field>
        <Field label={t.security.permission}>
          <select value={aPerm} onChange={(e) => setAPerm(e.target.value)}>
            <option value="allow">{t.security.permAllow}</option>
            <option value="deny">{t.security.permDeny}</option>
          </select>
        </Field>
        <Field label={t.security.action}>
          <select value={aAct} onChange={(e) => setAAct(e.target.value)}>
            <option value="all">{t.common.all}</option>
            <option value="publish">{t.security.actPublish}</option>
            <option value="subscribe">{t.security.actSubscribe}</option>
          </select>
        </Field>
        <Field label={t.security.topicFilter}>
          <input className="font-mono" value={aTopic} onChange={(e) => setATopic(e.target.value)} placeholder="devices/${clientid}/#" />
        </Field>
        <button type="button" className="btn btn-primary" onClick={createAcl}>
          {t.security.addAcl}
        </button>
      </div>

      {acls.length ? (
        <div className="overflow-x-auto">
          <table className="data-table">
            <thead>
              <tr>
                <th scope="col">ID</th>
                <th scope="col">{t.security.permission}</th>
                <th scope="col">{t.security.action}</th>
                <th scope="col">{t.security.topic}</th>
                <th scope="col">{t.common.actions}</th>
              </tr>
            </thead>
            <tbody>
              {acls.map((r) => (
                <tr key={r.id}>
                  <td className="font-mono">{r.id}</td>
                  <td>
                    <StatusTag label={permLabel(r.permission)} tone={r.permission === 'allow' ? 'ok' : 'danger'} />
                  </td>
                  <td>{actLabel(r.action)}</td>
                  <td className="font-mono">{r.topic}</td>
                  <td>
                    <button type="button" className="btn btn-danger" onClick={() => deleteAcl(r.id)}>
                      {t.common.delete}
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : (
        <EmptyState title={t.security.noAcl} />
      )}
    </Panel>
  );
}
