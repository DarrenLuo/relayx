import { useCallback, useState } from 'react';
import { Plus, RefreshCw } from 'lucide-react';
import { api, usePoll } from '../../lib/api';
import { encPath, fmtNum, fmtTime } from '../../lib/format';
import { useI18n } from '../../lib/i18n';
import type { Paginated, PskEntryView, PskStoreMetrics } from '../../types/api';
import { useConfirm } from '../../components/ConfirmDialog';
import { Drawer } from '../../components/Drawer';
import { EmptyState } from '../../components/EmptyState';
import { SegmentedControl } from '../../components/SegmentedControl';
import { useToast } from '../../components/Toast';
import { Field, KvGrid, Panel, StatusTag, ToggleSwitch } from '../../components/UiPrimitives';

interface PskListResponse extends Paginated<PskEntryView> {
  metrics?: PskStoreMetrics;
}

export function PskPanel({ pollMs, refreshSeq }: { pollMs: number; refreshSeq: number }) {
  const { t } = useI18n();
  const confirm = useConfirm();
  const notify = useToast();

  const [items, setItems] = useState<PskEntryView[]>([]);
  const [metrics, setMetrics] = useState<PskStoreMetrics>({});
  const [addOpen, setAddOpen] = useState(false);
  const [reloadOpen, setReloadOpen] = useState(false);

  const [form, setForm] = useState({
    id: '',
    mode: 'raw' as 'raw' | 'hex',
    secret: '',
    description: '',
    enabled: true,
  });

  const [reloadForm, setReloadForm] = useState({
    mode: 'csv' as 'csv' | 'json' | 'file',
    separator: ':',
    csv: 'dev01:secret123\ndev02:hex:0011223344556677',
    json: '{"dev01": "secret123"}',
    filePath: '',
  });

  const load = useCallback(async (signal?: AbortSignal) => {
    const res = await api<PskListResponse>('/api/v5/psk', { signal }).catch(() => ({ data: [], metrics: {} }));
    setItems(res.data || []);
    setMetrics(res.metrics || {});
  }, []);

  const reload = usePoll(load, pollMs, true, refreshSeq);

  const submitAdd = async () => {
    const id = form.id.trim();
    const sec = form.secret.trim();
    if (!id) return notify(t.extensionsHub.pskIdRequired, 'error');
    if (!sec) return notify(t.extensionsHub.pskSecretRequired, 'error');
    const body = {
      id,
      ...(form.mode === 'hex' ? { secret_hex: sec } : { secret: sec }),
      description: form.description.trim() || undefined,
      enabled: form.enabled,
    };
    try {
      await api('/api/v5/psk', { method: 'POST', body: JSON.stringify(body) });
      setForm({ id: '', mode: 'raw', secret: '', description: '', enabled: true });
      setAddOpen(false);
      notify(t.extensionsHub.pskAdded);
      reload();
    } catch (err) {
      notify(err instanceof Error ? err.message : t.extensionsHub.pskAddFailed, 'error');
    }
  };

  const deleteEntry = async (id: string) => {
    const ok = await confirm({
      title: t.extensionsHub.pskDeleteTitle,
      message: `${t.extensionsHub.pskDeleteMsg} (${id})`,
      confirmLabel: t.common.delete,
      danger: true,
    });
    if (!ok) return;
    try {
      await api(`/api/v5/psk/${encPath(id)}`, { method: 'DELETE' });
      notify(t.extensionsHub.pskDeleted);
      reload();
    } catch (err) {
      notify(err instanceof Error ? err.message : t.extensionsHub.pskDeleteFailed, 'error');
    }
  };

  const submitReload = async () => {
    const sep = reloadForm.separator.trim().slice(0, 1) || undefined;
    let payload: Record<string, unknown>;
    if (reloadForm.mode === 'csv') {
      if (!reloadForm.csv.trim()) return notify(t.extensionsHub.pskReloadInputRequired, 'error');
      payload = { csv: reloadForm.csv, ...(sep ? { separator: sep } : {}) };
    } else if (reloadForm.mode === 'json') {
      if (!reloadForm.json.trim()) return notify(t.extensionsHub.pskReloadInputRequired, 'error');
      let parsed: unknown = reloadForm.json;
      try {
        parsed = JSON.parse(reloadForm.json) as unknown;
      } catch {
        parsed = reloadForm.json;
      }
      payload = { json: parsed };
    } else {
      if (!reloadForm.filePath.trim()) return notify(t.extensionsHub.pskReloadInputRequired, 'error');
      payload = { file_path: reloadForm.filePath.trim(), ...(sep ? { separator: sep } : {}) };
    }
    try {
      await api('/api/v5/psk/reload', { method: 'POST', body: JSON.stringify(payload) });
      setReloadOpen(false);
      notify(t.extensionsHub.pskReloaded);
      reload();
    } catch (err) {
      notify(err instanceof Error ? err.message : t.extensionsHub.pskReloadFailed, 'error');
    }
  };

  return (
    <div className="flex flex-col gap-5">
      <Panel
        title={t.extensionsHub.pskTitle}
        subtitle={t.extensionsHub.pskSub}
        actions={
          <>
            <button type="button" className="btn" onClick={() => setReloadOpen(true)}>
              <RefreshCw className="w-3.5 h-3.5" />
              <span>{t.extensionsHub.hotReload}</span>
            </button>
            <button type="button" className="btn btn-primary" onClick={() => setAddOpen(true)}>
              <Plus className="w-3.5 h-3.5" />
              <span>{t.extensionsHub.addPsk}</span>
            </button>
          </>
        }
      >
        <div className="mb-4">
          <KvGrid
            cols={3}
            items={[
              { label: t.extensionsHub.metricEntries, value: fmtNum(metrics.entries ?? items.length), numeric: true },
              { label: t.extensionsHub.metricLookups, value: fmtNum(metrics.lookups_total), numeric: true },
              { label: t.extensionsHub.metricHits, value: fmtNum(metrics.hits_total), numeric: true },
              { label: t.extensionsHub.metricMisses, value: fmtNum(metrics.misses_total), numeric: true },
              { label: t.extensionsHub.metricReloads, value: fmtNum(metrics.reloads_total), numeric: true },
            ]}
          />
        </div>

        {items.length ? (
          <div className="overflow-x-auto">
            <table className="data-table">
              <thead>
                <tr>
                  <th scope="col">{t.extensionsHub.pskId}</th>
                  <th scope="col">{t.extensionsHub.pskLenCol}</th>
                  <th scope="col">{t.common.status}</th>
                  <th scope="col">{t.common.description}</th>
                  <th scope="col">{t.extensionsHub.pskUpdatedCol}</th>
                  <th scope="col">{t.common.actions}</th>
                </tr>
              </thead>
              <tbody>
                {items.map((item) => (
                  <tr key={item.id}>
                    <td className="font-mono font-semibold">{item.id}</td>
                    <td className="tabular-nums font-mono">{item.secret_len} B</td>
                    <td>
                      <StatusTag
                        label={item.enabled ? t.common.enabled : t.common.disabled}
                        tone={item.enabled ? 'ok' : 'neutral'}
                      />
                    </td>
                    <td>{item.description || '-'}</td>
                    <td className="tabular-nums font-mono">{fmtTime(item.updated_at_ms)}</td>
                    <td>
                      <button type="button" className="btn btn-danger" onClick={() => deleteEntry(item.id)}>
                        {t.common.delete}
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <EmptyState title={t.extensionsHub.noPsk} description={t.extensionsHub.noPskDesc} />
        )}
      </Panel>

      <Drawer open={addOpen} title={t.extensionsHub.addPsk} subtitle="POST /api/v5/psk" onClose={() => setAddOpen(false)}>
        <div className="flex flex-col gap-3.5">
          <Field label={t.extensionsHub.pskId}>
            <input className="font-mono" value={form.id} onChange={(e) => setForm((f) => ({ ...f, id: e.target.value }))} placeholder={t.extensionsHub.pskIdPlaceholder} />
          </Field>
          <div>
            <span className="block t-sm font-medium text-ink-2 mb-1.5">{t.extensionsHub.pskSecretMode}</span>
            <SegmentedControl
              className="max-w-full overflow-x-auto"
              ariaLabel={t.extensionsHub.pskSecretMode}
              value={form.mode}
              onChange={(mode) => setForm((f) => ({ ...f, mode }))}
              options={[
                { value: 'raw', label: t.extensionsHub.pskModeRaw },
                { value: 'hex', label: t.extensionsHub.pskModeHex },
              ]}
            />
          </div>
          <Field label={form.mode === 'hex' ? t.extensionsHub.pskSecretHex : t.extensionsHub.pskSecret}>
            <input
              type="password"
              className="font-mono"
              value={form.secret}
              onChange={(e) => setForm((f) => ({ ...f, secret: e.target.value }))}
              placeholder={form.mode === 'hex' ? t.extensionsHub.pskHexPlaceholder : t.extensionsHub.pskSecretPlaceholder}
            />
          </Field>
          <Field label={t.common.description}>
            <input value={form.description} onChange={(e) => setForm((f) => ({ ...f, description: e.target.value }))} />
          </Field>
          <ToggleSwitch label={t.common.enabled} checked={form.enabled} onChange={(enabled) => setForm((f) => ({ ...f, enabled }))} />
          <div className="flex justify-end gap-2 pt-3 border-t border-line">
            <button type="button" className="btn" onClick={() => setAddOpen(false)}>{t.common.cancel}</button>
            <button type="button" className="btn btn-primary" onClick={submitAdd}>{t.common.save}</button>
          </div>
        </div>
      </Drawer>

      <Drawer open={reloadOpen} title={t.extensionsHub.pskReloadTitle} subtitle={t.extensionsHub.pskReloadSub} onClose={() => setReloadOpen(false)}>
        <div className="flex flex-col gap-3.5">
          <div>
            <span className="block t-sm font-medium text-ink-2 mb-1.5">{t.extensionsHub.pskReloadMode}</span>
            <SegmentedControl
              className="max-w-full overflow-x-auto"
              ariaLabel={t.extensionsHub.pskReloadMode}
              value={reloadForm.mode}
              onChange={(mode) => setReloadForm((f) => ({ ...f, mode }))}
              options={[
                { value: 'csv', label: t.extensionsHub.pskModeCsv },
                { value: 'json', label: t.extensionsHub.pskModeJson },
                { value: 'file', label: t.extensionsHub.pskModeFile },
              ]}
            />
          </div>
          {reloadForm.mode !== 'json' ? (
            <Field label={t.extensionsHub.pskSeparator}>
              <input className="font-mono" maxLength={1} value={reloadForm.separator} onChange={(e) => setReloadForm((f) => ({ ...f, separator: e.target.value }))} />
            </Field>
          ) : null}
          {reloadForm.mode === 'csv' ? (
            <Field label={t.extensionsHub.pskCsvLabel}>
              <textarea rows={5} value={reloadForm.csv} onChange={(e) => setReloadForm((f) => ({ ...f, csv: e.target.value }))} />
            </Field>
          ) : reloadForm.mode === 'json' ? (
            <Field label={t.extensionsHub.pskJsonLabel}>
              <textarea rows={5} value={reloadForm.json} onChange={(e) => setReloadForm((f) => ({ ...f, json: e.target.value }))} />
            </Field>
          ) : (
            <Field label={t.extensionsHub.pskFileLabel}>
              <input className="font-mono" value={reloadForm.filePath} onChange={(e) => setReloadForm((f) => ({ ...f, filePath: e.target.value }))} placeholder="/etc/relayx/psk.csv" />
            </Field>
          )}
          <div className="flex justify-end gap-2 pt-3 border-t border-line">
            <button type="button" className="btn" onClick={() => setReloadOpen(false)}>{t.common.cancel}</button>
            <button type="button" className="btn btn-primary" onClick={submitReload}>{t.extensionsHub.hotReload}</button>
          </div>
        </div>
      </Drawer>
    </div>
  );
}
