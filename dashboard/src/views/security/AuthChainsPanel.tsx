import { useRef, useState } from 'react';
import { ArrowDown, ArrowUp, Upload } from 'lucide-react';
import { api } from '../../lib/api';
import { CHAIN_BACKENDS, canonicalChainId, type ChainBackend, type ChainKind } from '../../lib/authChains';
import { encPath, fmtJson, fmtNum } from '../../lib/format';
import { useI18n } from '../../lib/i18n';
import type { ChainSourceInfo, CsvImportReport } from '../../types/api';
import { useConfirm } from '../../components/ConfirmDialog';
import { Drawer } from '../../components/Drawer';
import { EmptyState } from '../../components/EmptyState';
import { useToast } from '../../components/Toast';
import { Field, Panel, ToggleSwitch } from '../../components/UiPrimitives';

interface AuthChainsPanelProps {
  authnSources: ChainSourceInfo[];
  authzSources: ChainSourceInfo[];
  onChanged: () => void;
}

export function AuthChainsPanel({ authnSources, authzSources, onChanged }: AuthChainsPanelProps) {
  const { t } = useI18n();
  const confirm = useConfirm();
  const notify = useToast();

  const [csvText, setCsvText] = useState('username,password,is_superuser\ndevice01,secret123,false\n');
  const [csvReport, setCsvReport] = useState<string | null>(null);
  const csvFileRef = useRef<HTMLInputElement | null>(null);

  const [addKind, setAddKind] = useState<ChainKind | null>(null);
  const [srcBackend, setSrcBackend] = useState<ChainBackend>('built_in_database');
  const [pluginName, setPluginName] = useState('');
  const [srcConfig, setSrcConfig] = useState('{}');
  const srcId = addKind && canonicalChainId(addKind, srcBackend, pluginName);

  const openSource = (kind: ChainKind) => {
    setAddKind(kind);
    setSrcBackend('built_in_database');
    setPluginName('');
    setSrcConfig('{}');
  };

  const toggleSource = async (base: string, src: ChainSourceInfo) => {
    try {
      await api(`${base}/${encPath(src.id)}`, {
        method: 'PUT',
        body: JSON.stringify({ enabled: !src.enabled }),
      });
      onChanged();
    } catch (err) {
      notify(err instanceof Error ? err.message : t.security.opFail, 'error');
    }
  };

  const moveSource = async (base: string, list: ChainSourceInfo[], idx: number, dir: -1 | 1) => {
    const target = list[idx];
    const neighbor = list[idx + dir];
    if (!target || !neighbor) return;
    const position = dir === -1 ? `before:${neighbor.id}` : `after:${neighbor.id}`;
    try {
      await api(`${base}/${encPath(target.id)}/position`, {
        method: 'POST',
        body: JSON.stringify({ position }),
      });
      onChanged();
    } catch (err) {
      notify(err instanceof Error ? err.message : t.security.opFail, 'error');
    }
  };

  const deleteSource = async (base: string, id: string) => {
    const ok = await confirm({
      title: t.security.removeSourceTitle,
      message: t.security.removeSourceMsg.replace('{id}', id),
      confirmLabel: t.security.removeBtn,
      danger: true,
    });
    if (!ok) return;
    try {
      await api(`${base}/${encPath(id)}`, { method: 'DELETE' });
      notify(t.security.sourceRemoved.replace('{id}', id));
      onChanged();
    } catch (err) {
      notify(err instanceof Error ? err.message : t.security.opFail, 'error');
    }
  };

  const createSource = async () => {
    if (!addKind || !srcId) return;
    const base = addKind === 'authn' ? '/api/v5/authentication' : '/api/v5/authorization/sources';
    try {
      const config = srcConfig.trim() ? (JSON.parse(srcConfig) as Record<string, unknown>) : {};
      const provider = addKind === 'authn' ? { backend: srcBackend } : { type: srcBackend };
      await api(base, {
        method: 'POST',
        body: JSON.stringify({ id: srcId, ...provider, enabled: true, config }),
      });
      setAddKind(null);
      notify(t.security.sourceAdded);
      onChanged();
    } catch (err) {
      notify(err instanceof Error ? err.message : t.security.opFail, 'error');
    }
  };

  const importCsv = async () => {
    if (!csvText.trim()) {
      notify(t.security.csvEmptyErr, 'error');
      return;
    }
    try {
      const res = await api<CsvImportReport>('/api/v5/authentication/users/import_csv', {
        method: 'POST',
        body: JSON.stringify({ csv: csvText }),
      });
      setCsvReport(fmtJson(res));
      if (res.failed > 0) {
        notify(t.security.csvFailures
          .replace('{imported}', fmtNum(res.imported))
          .replace('{failed}', fmtNum(res.failed)), 'error');
      } else {
        notify(t.security.csvImported.replace('{count}', fmtNum(res.imported)));
      }
      onChanged();
    } catch (err) {
      notify(err instanceof Error ? err.message : t.security.opFail, 'error');
    }
  };

  const renderChainTable = (list: ChainSourceInfo[], base: string, emptyTitle: string) =>
    list.length ? (
      <div className="overflow-x-auto">
        <table className="data-table">
          <thead>
            <tr>
              <th scope="col">ID</th>
              <th scope="col">{t.security.colBackend}</th>
              <th scope="col">{t.security.colChainMetrics}</th>
              <th scope="col">{t.common.enabled}</th>
              <th scope="col">{t.common.actions}</th>
            </tr>
          </thead>
          <tbody>
            {list.map((s, idx) => (
              <tr key={s.id}>
                <td className="font-mono font-semibold">{s.id}</td>
                <td className="font-mono">{s.backend || s.type || s.mechanism || '-'}</td>
                <td className="tabular-nums">
                  {fmtNum(s.metrics?.allow)} / {fmtNum(s.metrics?.deny)} / {fmtNum(s.metrics?.failed)}
                </td>
                <td>
                  <ToggleSwitch label="" checked={s.enabled} onChange={() => toggleSource(base, s)} />
                </td>
                <td>
                  <div className="inline-flex gap-1">
                    <button
                      type="button"
                      disabled={idx === 0}
                      className="btn btn-subtle px-2"
                      aria-label={t.common.moveUp}
                      onClick={() => moveSource(base, list, idx, -1)}
                    >
                      <ArrowUp className="w-3.5 h-3.5" />
                    </button>
                    <button
                      type="button"
                      disabled={idx === list.length - 1}
                      className="btn btn-subtle px-2"
                      aria-label={t.common.moveDown}
                      onClick={() => moveSource(base, list, idx, 1)}
                    >
                      <ArrowDown className="w-3.5 h-3.5" />
                    </button>
                    <button type="button" className="btn btn-danger" onClick={() => deleteSource(base, s.id)}>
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
      <EmptyState title={emptyTitle} />
    );

  return (
    <div className="flex flex-col gap-5">
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <Panel
          title={t.security.authnTitle}
          subtitle={t.security.authnSub}
          actions={
            <button type="button" className="btn btn-primary" onClick={() => openSource('authn')}>
              {t.common.add}
            </button>
          }
        >
          {renderChainTable(authnSources, '/api/v5/authentication', t.security.noAuthnSources)}
        </Panel>

        <Panel
          title={t.security.authzTitle}
          subtitle={t.security.authzSub}
          actions={
            <button type="button" className="btn btn-primary" onClick={() => openSource('authz')}>
              {t.common.add}
            </button>
          }
        >
          {renderChainTable(authzSources, '/api/v5/authorization/sources', t.security.noAuthzSources)}
        </Panel>
      </div>

      <Panel
        title={t.security.csvTitle}
        subtitle={t.security.csvSub}
        actions={
          <>
            <input
              ref={csvFileRef}
              type="file"
              accept=".csv,text/csv,text/plain"
              className="hidden"
              onChange={async (e) => {
                const file = e.target.files?.[0];
                if (!file) return;
                setCsvText(await file.text());
                notify(t.security.fileLoaded.replace('{file}', file.name));
                e.target.value = '';
              }}
            />
            <button type="button" className="btn" onClick={() => csvFileRef.current?.click()}>
              <Upload className="w-3.5 h-3.5" />
              <span>{t.security.chooseCsv}</span>
            </button>
            <button type="button" className="btn btn-primary" onClick={importCsv}>
              {t.security.importCsv}
            </button>
          </>
        }
      >
        <Field label={t.security.csvContentLabel}>
          <textarea rows={4} value={csvText} onChange={(e) => setCsvText(e.target.value)} />
        </Field>
        {csvReport ? <pre className="code-box mt-3">{csvReport}</pre> : null}
      </Panel>

      <Drawer
        open={addKind !== null}
        title={addKind === 'authn' ? t.security.addAuthnTitle : t.security.addAuthzTitle}
        subtitle={addKind === 'authn' ? 'POST /api/v5/authentication' : 'POST /api/v5/authorization/sources'}
        onClose={() => setAddKind(null)}
      >
        <div className="flex flex-col gap-4">
          <Field label={t.security.colBackend}>
            <select value={srcBackend} onChange={(e) => setSrcBackend(e.target.value as ChainBackend)}>
              {addKind && CHAIN_BACKENDS[addKind].map((backend) => (
                <option key={backend} value={backend}>{backend}</option>
              ))}
            </select>
          </Field>
          {srcBackend === 'grpc_plugin' && (
            <Field label={t.security.pluginName}>
              <input required className="font-mono" value={pluginName} onChange={(e) => setPluginName(e.target.value)} />
            </Field>
          )}
          <Field label={t.security.sourceId}>
            <input className="font-mono" value={srcId ?? ''} readOnly />
          </Field>
          <Field label={t.security.providerConfig}>
            <textarea rows={5} value={srcConfig} onChange={(e) => setSrcConfig(e.target.value)} />
          </Field>
          <div className="pt-2 border-t border-line">
            <button type="button" className="btn btn-primary" disabled={!srcId} onClick={createSource}>
              {t.common.add}
            </button>
          </div>
        </div>
      </Drawer>
    </div>
  );
}
