import { useEffect, useState } from 'react';
import { api } from '../lib/api';
import { usePagedList } from '../lib/usePagedList';
import { encPath, fmtJson, fmtNum } from '../lib/format';
import { useI18n } from '../lib/i18n';
import type { RuleInfo, RuleTestResult } from '../types/api';
import { useConfirm } from '../components/ConfirmDialog';
import { EmptyState } from '../components/EmptyState';
import { PaginationBar } from '../components/PaginationBar';
import { SegmentedControl } from '../components/SegmentedControl';
import { useToast } from '../components/Toast';
import { Field, Panel, SectionHead, StatusTag } from '../components/UiPrimitives';
import { RULE_PRESETS, RuleDrawer, type RulePresetKey } from './rules/RuleDrawer';

const DEFAULT_CTX = JSON.stringify(
  { topic: 'sensors/room1/temp', clientid: 'sim-1', qos: 1, payload: { temp: 42.5 } },
  null,
  2,
);

interface RulesViewProps {
  pollMs: number;
  refreshSeq: number;
  onCountChange: (count: number) => void;
}

export function RulesView({ pollMs, refreshSeq, onCountChange }: RulesViewProps) {
  const { t } = useI18n();
  const { data: rules, meta, setPage, reload } = usePagedList<RuleInfo>('/api/v5/rules', pollMs, refreshSeq);
  const [preset, setPreset] = useState<RulePresetKey>('temp');
  const [drySql, setDrySql] = useState(RULE_PRESETS.temp.sql);
  const [dryCtx, setDryCtx] = useState(DEFAULT_CTX);
  const [dryResult, setDryResult] = useState<{ state: 'idle' | 'ok' | 'miss' | 'err'; body: string }>({
    state: 'idle',
    body: '',
  });
  const [drawerOpen, setDrawerOpen] = useState(false);
  const [editing, setEditing] = useState<RuleInfo | null>(null);

  const confirm = useConfirm();
  const notify = useToast();

  const count = meta?.count ?? rules.length;
  useEffect(() => onCountChange(count), [count, onCountChange]);

  const runDryTest = async () => {
    try {
      const context: unknown = JSON.parse(dryCtx);
      const res = await api<RuleTestResult>('/api/v5/rule_test', {
        method: 'POST',
        body: JSON.stringify({ sql: drySql, context }),
      });
      setDryResult({ state: res.matched ? 'ok' : 'miss', body: fmtJson(res) });
    } catch (err) {
      const msg = err instanceof Error ? err.message : t.rules.testFailed;
      setDryResult({ state: 'err', body: msg });
      notify(msg, 'error');
    }
  };

  const toggleRule = async (r: RuleInfo) => {
    try {
      await api(`/api/v5/rules/${encPath(r.id)}`, {
        method: 'PUT',
        body: JSON.stringify({
          id: r.id,
          name: r.name,
          sql: r.sql,
          actions: r.actions || [],
          enable: !r.enable,
          description: r.description || '',
        }),
      });
      notify((r.enable ? t.rules.disabledToast : t.rules.enabledToast).replace('{id}', r.id));
      reload();
    } catch (err) {
      notify(err instanceof Error ? err.message : t.rules.updateFailed, 'error');
    }
  };

  const deleteRule = async (id: string) => {
    const ok = await confirm({
      title: t.rules.deleteTitle,
      message: t.rules.deleteMsg.replace('{id}', id),
      confirmLabel: t.rules.deleteBtn,
      danger: true,
    });
    if (!ok) return;
    try {
      await api(`/api/v5/rules/${encPath(id)}`, { method: 'DELETE' });
      notify(t.rules.deleted);
      reload();
    } catch (err) {
      notify(err instanceof Error ? err.message : t.rules.deleteFailed, 'error');
    }
  };

  return (
    <div className="flex flex-col gap-5">
      <SectionHead
        title={t.rules.title}
        subtitle={t.rules.subtitle}
        actions={
          <button
            type="button"
            className="btn btn-primary"
            onClick={() => {
              setEditing(null);
              setDrawerOpen(true);
            }}
          >
            {t.rules.newRule}
          </button>
        }
      />

      <Panel
        title={t.rules.dryRunTitle}
        subtitle={t.rules.dryRunSub}
        actions={
          dryResult.state !== 'idle' ? (
            <StatusTag
              label={dryResult.state === 'ok' ? t.rules.matched : dryResult.state === 'miss' ? t.rules.noMatch : t.rules.sqlError}
              tone={dryResult.state === 'ok' ? 'ok' : dryResult.state === 'miss' ? 'warn' : 'danger'}
            />
          ) : null
        }
      >
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-3 mb-3">
          <Field label={t.rules.sqlStmt}>
            <textarea rows={3} value={drySql} onChange={(e) => setDrySql(e.target.value)} />
          </Field>
          <Field label={t.rules.sampleCtx}>
            <textarea rows={3} value={dryCtx} onChange={(e) => setDryCtx(e.target.value)} />
          </Field>
        </div>
        <div className="flex flex-wrap items-center gap-2 mb-3">
          <button type="button" className="btn" onClick={runDryTest}>
            {t.rules.runDryTest}
          </button>
          <SegmentedControl
            ariaLabel={t.rules.samplesAria}
            value={preset}
            onChange={(k) => {
              setPreset(k);
              setDrySql(RULE_PRESETS[k].sql);
            }}
            options={[
              { value: 'temp', label: t.rules.presetTemp },
              { value: 'repub', label: t.rules.presetFanout },
              { value: 'webhook', label: 'Webhook' },
            ]}
          />
        </div>
        <pre className="code-box">{dryResult.state === 'idle' ? t.rules.dryRunIdle : dryResult.body}</pre>
      </Panel>

      <Panel title={t.rules.deployedTitle} subtitle={t.rules.deployedSub}>
        {rules.length ? (
          <div className="overflow-x-auto">
            <table className="data-table">
              <thead>
                <tr>
                  <th scope="col">{t.rules.colRule}</th>
                  <th scope="col">{t.rules.sqlStmt}</th>
                  <th scope="col">{t.common.status}</th>
                  <th scope="col">{t.rules.matched}</th>
                  <th scope="col">{t.rules.passed}</th>
                  <th scope="col">{t.rules.okFail}</th>
                  <th scope="col">{t.common.actions}</th>
                </tr>
              </thead>
              <tbody>
                {rules.map((r) => (
                  <tr key={r.id}>
                    <td>
                      <div className="font-mono font-semibold">{r.id}</div>
                      <div className="t-sm text-ink-2">{r.name}</div>
                    </td>
                    <td className="font-mono max-w-[360px] break-words">{r.sql}</td>
                    <td>
                      <StatusTag label={r.enable ? t.common.enabled : t.common.disabled} tone={r.enable ? 'ok' : 'neutral'} />
                    </td>
                    <td className="tabular-nums">{fmtNum(r.metrics?.matched)}</td>
                    <td className="tabular-nums">{fmtNum(r.metrics?.passed)}</td>
                    <td className="tabular-nums">
                      {fmtNum(r.metrics?.actions_success)} / {fmtNum(r.metrics?.actions_failed)}
                    </td>
                    <td>
                      <div className="inline-flex gap-1.5">
                        <button
                          type="button"
                          className="btn"
                          onClick={() => {
                            setEditing(r);
                            setDrawerOpen(true);
                          }}
                        >
                          {t.common.edit}
                        </button>
                        <button type="button" className="btn btn-subtle" onClick={() => toggleRule(r)}>
                          {r.enable ? t.common.disable : t.common.enable}
                        </button>
                        <button type="button" className="btn btn-danger" onClick={() => deleteRule(r.id)}>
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
          <EmptyState title={t.rules.emptyTitle} description={t.rules.emptyDesc} />
        )}
        {meta && <PaginationBar {...meta} label={t.rules.deployedTitle} onPageChange={setPage} />}
      </Panel>

      <RuleDrawer
        open={drawerOpen}
        editing={editing}
        onClose={() => setDrawerOpen(false)}
        onSaved={reload}
        onLoadDryRun={setDrySql}
      />
    </div>
  );
}
