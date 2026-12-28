import { useCallback, useEffect, useRef, useState } from 'react';
import { ArrowDown, ArrowUp, Plus, Trash2 } from 'lucide-react';
import { api, usePoll } from '../../lib/api';
import { encPath, fmtJson, fmtNum } from '../../lib/format';
import { useI18n } from '../../lib/i18n';
import type {
  SchemaInfo,
  SchemaValidationRule,
  ValidationCheckItem,
  ValidationFailureAction,
  ValidationStrategy,
  ValidationTestResult,
} from '../../types/api';
import { useConfirm } from '../../components/ConfirmDialog';
import { Drawer } from '../../components/Drawer';
import { EmptyState } from '../../components/EmptyState';
import { useToast } from '../../components/Toast';
import { Field, Panel, StatusTag, ToggleSwitch, type StatusTone } from '../../components/UiPrimitives';
import { extractList, reorderPipelineRule } from './TransformStepBuilder';

interface CheckDraft {
  kind: 'schema' | 'sql' | 'inline_json_schema';
  value: string;
  messageType?: string | null;
}
interface RuleDraft {
  editing: string | null; name: string; description: string; topics: string;
  strategy: ValidationStrategy; failure_action: ValidationFailureAction;
  log_failure: boolean; enable: boolean; checks: CheckDraft[];
}
const EMPTY_DRAFT: RuleDraft = {
  editing: null, name: '', description: '', topics: 'sensors/#', strategy: 'all_pass',
  failure_action: 'drop', log_failure: true, enable: true, checks: [{ kind: 'schema', value: '' }],
};

function parseCheck(c: ValidationCheckItem): CheckDraft {
  const k = c.kind as Record<string, string> | undefined;
  if (c.type === 'inline_json_schema') {
    return { kind: c.type, value: JSON.stringify(c.schema, null, 2) };
  }
  const name = typeof c.schema === 'string' ? c.schema : '';
  const isSql = c.type === 'sql' || Boolean(c.expression || c.sql || k?.sql || k?.type === 'sql');
  return isSql
    ? { kind: 'sql', value: c.expression || c.sql || k?.sql || k?.value || '' }
    : { kind: 'schema', value: c.schema_name || name || k?.schema || k?.value || '', messageType: c.message_type };
}

function toCheck(c: CheckDraft): ValidationCheckItem {
  if (c.kind === 'sql') return { type: 'sql', expression: c.value };
  if (c.kind === 'inline_json_schema') return { type: c.kind, schema: JSON.parse(c.value) };
  return { type: 'schema', schema_name: c.value.trim(), message_type: c.messageType };
}

export function SchemaValidationPanel({ pollMs, refreshSeq }: { pollMs: number; refreshSeq: number }) {
  const { t } = useI18n();
  const confirm = useConfirm();
  const notify = useToast();

  const [rules, setRules] = useState<SchemaValidationRule[]>([]);
  const [schemas, setSchemas] = useState<SchemaInfo[]>([]);
  const [drawerOpen, setDrawerOpen] = useState(false);
  const [draft, setDraft] = useState<RuleDraft>(EMPTY_DRAFT);
  const [dry, setDry] = useState({ rule: '', topic: 'sensors/room1/temp', payload: '{"temp": 42.5, "unit": "C"}', state: 'idle' as 'idle' | 'ok' | 'fail', body: '' });

  const [dryRunning, setDryRunning] = useState(false);
  const dryRequest = useRef<AbortController | null>(null);
  const dryRequestId = useRef(0);

  const editDry = useCallback((field: 'rule' | 'topic' | 'payload', value: string) => {
    ++dryRequestId.current;
    dryRequest.current?.abort();
    dryRequest.current = null;
    setDryRunning(false);
    setDry((cur) => ({ ...cur, [field]: value, state: 'idle', body: '' }));
  }, []);

  useEffect(() => () => {
    ++dryRequestId.current;
    dryRequest.current?.abort();
  }, []);
  useEffect(() => {
    if (dry.rule && !rules.some((rule) => rule.name === dry.rule)) editDry('rule', '');
  }, [dry.rule, rules, editDry]);

  const load = useCallback(async (signal?: AbortSignal) => {
    const [rRes, sRes] = await Promise.all([
      api<unknown>('/api/v5/schema_validation', { signal }),
      api<unknown>('/api/v5/schemas', { signal }).catch(() => []),
    ]);
    if (signal?.aborted) return;
    const list = extractList<SchemaValidationRule>(rRes);
    setRules(list);
    setSchemas(extractList<SchemaInfo>(sRes));
  }, []);

  const reload = usePoll(load, pollMs, true, refreshSeq);

  const actionMeta = (act: ValidationFailureAction): { label: string; tone: StatusTone } =>
    act === 'disconnect' ? { label: t.pipelines.actDisconnect, tone: 'danger' }
      : act === 'ignore' ? { label: t.pipelines.actIgnore, tone: 'neutral' }
      : { label: t.pipelines.actDrop, tone: 'warn' };

  const openCreate = () => { setDraft({ ...EMPTY_DRAFT, checks: [{ kind: 'schema', value: schemas[0]?.name || '' }] }); setDrawerOpen(true); };
  const openEdit = (r: SchemaValidationRule) => {
    setDraft({
      editing: r.name, name: r.name, description: r.description || '', topics: (r.topics || []).join(', '),
      strategy: r.strategy || 'all_pass', failure_action: r.failure_action || 'drop',
      log_failure: r.log_failure ?? true, enable: r.enable,
      checks: (r.checks || []).length ? r.checks.map(parseCheck) : [{ kind: 'schema', value: '' }],
    });
    setDrawerOpen(true);
  };

  const saveRule = async () => {
    const name = draft.name.trim();
    const topics = draft.topics.split(',').map((s) => s.trim()).filter(Boolean);
    if (!name) return notify(t.pipelines.nameRequired, 'error');
    if (!topics.length) return notify(t.pipelines.topicsRequired, 'error');
    if (!draft.checks.length || draft.checks.some((c) => !c.value.trim())) return notify(t.pipelines.checksRequired, 'error');
    try {
      const checks = draft.checks.map(toCheck);
      const body = { name, description: draft.description.trim(), enable: draft.enable, topics, strategy: draft.strategy, failure_action: draft.failure_action, log_failure: draft.log_failure, checks };
      await api(draft.editing ? `/api/v5/schema_validation/${encPath(draft.editing)}` : '/api/v5/schema_validation', {
        method: draft.editing ? 'PUT' : 'POST', body: JSON.stringify(body),
      });
      setDrawerOpen(false);
      notify(t.pipelines.saved);
      reload();
    } catch (err) { notify(err instanceof Error ? err.message : t.pipelines.saveFailed, 'error'); }
  };

  const toggleRule = async (r: SchemaValidationRule) => {
    try {
      await api(`/api/v5/schema_validation/${encPath(r.name)}/enable`, { method: 'PUT', body: JSON.stringify({ enable: !r.enable }) });
      notify(t.pipelines.updated);
      reload();
    } catch (err) { notify(err instanceof Error ? err.message : t.pipelines.updateFailed, 'error'); }
  };

  const moveRule = async (idx: number, dir: -1 | 1) => {
    try {
      await reorderPipelineRule('/api/v5/schema_validation', rules.map((r) => r.name), idx, dir);
      notify(t.pipelines.reordered);
      reload();
    } catch (err) { notify(err instanceof Error ? err.message : t.pipelines.reorderFailed, 'error'); }
  };

  const deleteRule = async (name: string) => {
    const ok = await confirm({ title: t.pipelines.deleteValTitle, message: `${t.pipelines.deleteValMsg} (${name})`, confirmLabel: t.common.delete, danger: true });
    if (!ok) return;
    try {
      await api(`/api/v5/schema_validation/${encPath(name)}`, { method: 'DELETE' });
      notify(t.pipelines.deleted);
      reload();
    } catch (err) { notify(err instanceof Error ? err.message : t.pipelines.deleteFailed, 'error'); }
  };

  const runDryRun = async () => {
    const selected = rules.find((r) => r.name === dry.rule);
    if (!selected) return notify(t.pipelines.selectRuleHint, 'error');
    dryRequest.current?.abort();
    const ctrl = new AbortController();
    const id = ++dryRequestId.current;
    dryRequest.current = ctrl;
    setDryRunning(true);
    setDry((cur) => ({ ...cur, state: 'idle', body: '' }));
    try {
      const res = await api<ValidationTestResult>('/api/v5/schema_validation/test', {
        method: 'POST', signal: ctrl.signal,
        body: JSON.stringify({ rule_name: dry.rule, topic: dry.topic, payload: dry.payload }),
      });
      if (id !== dryRequestId.current) return;
      const passed = res.passed === true || res.outcome === 'passed' || (typeof res.outcome === 'object' && res.outcome !== null && (res.outcome as { outcome?: string }).outcome === 'passed');
      setDry((cur) => ({ ...cur, state: passed ? 'ok' : 'fail', body: fmtJson(res) }));
    } catch (err) {
      if (id !== dryRequestId.current || (err instanceof Error && err.name === 'AbortError')) return;
      const msg = err instanceof Error ? err.message : t.pipelines.dryRunFailed;
      setDry((cur) => ({ ...cur, state: 'fail', body: msg }));
      notify(msg, 'error');
    } finally {
      if (id === dryRequestId.current) {
        dryRequest.current = null;
        setDryRunning(false);
      }
    }
  };

  const setCheckVal = (idx: number, value: string) =>
    setDraft((d) => ({ ...d, checks: d.checks.map((c, i) => (i === idx ? { ...c, value } : c)) }));

  return (
    <div className="flex flex-col gap-5">
      <Panel
        title={t.pipelines.valTitle}
        subtitle={t.pipelines.valSub}
        actions={<button type="button" className="btn btn-primary" onClick={openCreate}><Plus className="w-3.5 h-3.5" /><span>{t.pipelines.newValRule}</span></button>}
      >
        {rules.length ? (
          <div className="overflow-x-auto">
            <table className="data-table">
              <thead>
                <tr>
                  <th scope="col">{t.common.name}</th>
                  <th scope="col">{t.pipelines.topics}</th>
                  <th scope="col">{t.pipelines.strategy}</th>
                  <th scope="col">{t.pipelines.checksCol}</th>
                  <th scope="col">{t.pipelines.failureAction}</th>
                  <th scope="col">{t.pipelines.metricsCol}</th>
                  <th scope="col">{t.common.enabled}</th>
                  <th scope="col">{t.common.actions}</th>
                </tr>
              </thead>
              <tbody>
                {rules.map((r, idx) => {
                  const act = actionMeta(r.failure_action);
                  return (
                    <tr key={r.name}>
                      <td><div className="font-mono font-semibold">{r.name}</div>{r.description ? <div className="t-sm text-ink-2">{r.description}</div> : null}</td>
                      <td className="font-mono">{(r.topics || []).join(', ') || '-'}</td>
                      <td>{r.strategy === 'any_pass' ? t.pipelines.stratAny : t.pipelines.stratAll}</td>
                      <td className="font-mono max-w-[260px] break-words">{(r.checks || []).map((c) => { const p = parseCheck(c); return `${p.kind}:${p.value || '?'}`; }).join(', ') || '-'}</td>
                      <td><StatusTag label={act.label} tone={act.tone} /></td>
                      <td className="tabular-nums">{fmtNum(r.metrics?.matched)} / {fmtNum(r.metrics?.succeeded)} / {fmtNum(r.metrics?.failed)}</td>
                      <td><ToggleSwitch label="" ariaLabel={`${t.common.enabled}: ${r.name}`} checked={r.enable} onChange={() => toggleRule(r)} /></td>
                      <td>
                        <div className="inline-flex items-center gap-1">
                          <button type="button" className="btn btn-subtle px-2" disabled={idx === 0} aria-label={t.common.moveUp} onClick={() => moveRule(idx, -1)}><ArrowUp className="w-3.5 h-3.5" /></button>
                          <button type="button" className="btn btn-subtle px-2" disabled={idx === rules.length - 1} aria-label={t.common.moveDown} onClick={() => moveRule(idx, 1)}><ArrowDown className="w-3.5 h-3.5" /></button>
                          <button type="button" className="btn" onClick={() => openEdit(r)}>{t.common.edit}</button>
                          <button type="button" className="btn btn-danger" onClick={() => deleteRule(r.name)}>{t.common.delete}</button>
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        ) : <EmptyState title={t.pipelines.noValRules} description={t.pipelines.noValRulesDesc} />}
      </Panel>

      <Panel
        title={t.pipelines.valTestTitle}
        subtitle={t.pipelines.valTestSub}
        actions={dry.state !== 'idle' ? <StatusTag label={dry.state === 'ok' ? t.pipelines.dryRunPass : t.pipelines.dryRunFail} tone={dry.state === 'ok' ? 'ok' : 'danger'} /> : null}
      >
        <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 mb-3">
          <Field label={t.pipelines.ruleSelect}>
            <select value={dry.rule} onChange={(e) => editDry('rule', e.target.value)}>
              <option value="">{t.pipelines.selectRuleHint}</option>
              {rules.map((r) => <option key={r.name} value={r.name}>{r.name}</option>)}
            </select>
          </Field>
          <Field label={t.pipelines.sampleTopic}><input className="font-mono" value={dry.topic} onChange={(e) => editDry('topic', e.target.value)} /></Field>
        </div>
        <Field label={t.pipelines.samplePayload} className="mb-3"><textarea rows={3} value={dry.payload} onChange={(e) => editDry('payload', e.target.value)} /></Field>
        <div className="mb-3"><button type="button" className="btn btn-primary" disabled={!dry.rule || dryRunning} aria-busy={dryRunning} onClick={runDryRun}>{t.pipelines.runDryRun}</button></div>
        <pre className="code-box">{dry.body || t.pipelines.dryRunIdle}</pre>
      </Panel>

      <Drawer
        open={drawerOpen}
        title={draft.editing ? t.pipelines.editValRule : t.pipelines.newValRule}
        subtitle={draft.editing ? `PUT /api/v5/schema_validation/${draft.editing}` : 'POST /api/v5/schema_validation'}
        onClose={() => setDrawerOpen(false)}
      >
        <div className="flex flex-col gap-3.5">
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <Field label={t.common.name}><input className="font-mono" disabled={Boolean(draft.editing)} value={draft.name} onChange={(e) => setDraft((d) => ({ ...d, name: e.target.value }))} placeholder={t.pipelines.namePlaceholder} /></Field>
            <Field label={t.common.description}><input value={draft.description} onChange={(e) => setDraft((d) => ({ ...d, description: e.target.value }))} placeholder={t.pipelines.descPlaceholder} /></Field>
          </div>
          <Field label={t.pipelines.topics}><input className="font-mono" value={draft.topics} onChange={(e) => setDraft((d) => ({ ...d, topics: e.target.value }))} placeholder={t.pipelines.topicsPlaceholder} /></Field>
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <Field label={t.pipelines.strategy}>
              <select value={draft.strategy} onChange={(e) => setDraft((d) => ({ ...d, strategy: e.target.value as ValidationStrategy }))}>
                <option value="all_pass">{t.pipelines.stratAll}</option>
                <option value="any_pass">{t.pipelines.stratAny}</option>
              </select>
            </Field>
            <Field label={t.pipelines.failureAction}>
              <select value={draft.failure_action} onChange={(e) => setDraft((d) => ({ ...d, failure_action: e.target.value as ValidationFailureAction }))}>
                <option value="drop">{t.pipelines.actDrop}</option>
                <option value="disconnect">{t.pipelines.actDisconnect}</option>
                <option value="ignore">{t.pipelines.actIgnore}</option>
              </select>
            </Field>
          </div>
          <ToggleSwitch label={t.pipelines.logFailure} description={t.pipelines.logFailureDesc} checked={draft.log_failure} onChange={(log_failure) => setDraft((d) => ({ ...d, log_failure }))} />
          <ToggleSwitch label={t.common.enabled} checked={draft.enable} onChange={(enable) => setDraft((d) => ({ ...d, enable }))} />
          <div className="flex flex-wrap items-center justify-between gap-2 pt-2 border-t border-line">
            <span className="t-sm font-semibold text-ink-1">{t.pipelines.checksCol}</span>
            <div className="flex flex-wrap gap-1.5">
              <button type="button" className="btn" onClick={() => setDraft((d) => ({ ...d, checks: [...d.checks, { kind: 'schema', value: schemas[0]?.name || '' }] }))}><Plus className="w-3.5 h-3.5" /><span>{t.pipelines.addSchemaCheck}</span></button>
              <button type="button" className="btn" onClick={() => setDraft((d) => ({ ...d, checks: [...d.checks, { kind: 'sql', value: '' }] }))}><Plus className="w-3.5 h-3.5" /><span>{t.pipelines.addSqlCheck}</span></button>
              <button type="button" className="btn" onClick={() => setDraft((d) => ({ ...d, checks: [...d.checks, { kind: 'inline_json_schema', value: '{}' }] }))}><Plus className="w-3.5 h-3.5" /><span>{t.pipelines.inlineSchema}</span></button>
            </div>
          </div>
          {draft.checks.map((chk, idx) => (
            <div key={idx} className="p-3 rounded-md bg-subtle border border-line flex flex-col gap-2.5">
              <div className="flex items-center justify-between gap-2">
                <span className="t-sm font-semibold text-ink-2">#{idx + 1} {chk.kind === 'sql' ? t.pipelines.checkTypeSql : chk.kind === 'schema' ? t.pipelines.checkTypeSchema : t.pipelines.inlineSchema}</span>
                <button type="button" className="btn btn-danger px-2" aria-label={t.common.delete} onClick={() => setDraft((d) => ({ ...d, checks: d.checks.filter((_, i) => i !== idx) }))}><Trash2 className="w-3.5 h-3.5" /></button>
              </div>
              {chk.kind === 'schema' ? (
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
                  <Field label={t.pipelines.schemaName}><input className="font-mono" value={chk.value} onChange={(e) => setCheckVal(idx, e.target.value)} placeholder={t.pipelines.schemaPlaceholder} /></Field>
                  <Field label={t.pipelines.messageType}>
                    <input className="font-mono" value={chk.messageType ?? ''} onChange={(e) => {
                      const messageType = e.target.value || null;
                      setDraft((d) => ({ ...d, checks: d.checks.map((c, i) => i === idx ? { ...c, messageType } : c) }));
                    }} />
                  </Field>
                  {schemas.length > 0 ? (
                    <Field label={t.pipelines.schemaPick} className="sm:col-span-2">
                      <select value={schemas.some((s) => s.name === chk.value) ? chk.value : ''} onChange={(e) => { if (e.target.value) setCheckVal(idx, e.target.value); }}>
                        <option value="">{t.common.none}</option>
                        {schemas.map((s) => <option key={s.name} value={s.name}>{s.name} ({s.type})</option>)}
                      </select>
                    </Field>
                  ) : null}
                </div>
              ) : chk.kind === 'inline_json_schema' ? (
                <Field label={t.pipelines.inlineSchema}>
                  <textarea rows={5} className="font-mono" value={chk.value} onChange={(e) => setCheckVal(idx, e.target.value)} />
                </Field>
              ) : (
                <Field label={t.pipelines.sqlExpr}><input className="font-mono" value={chk.value} onChange={(e) => setCheckVal(idx, e.target.value)} placeholder={t.pipelines.sqlPlaceholder} /></Field>
              )}
            </div>
          ))}
          <div className="flex justify-end gap-2 pt-3 border-t border-line">
            <button type="button" className="btn" onClick={() => setDrawerOpen(false)}>{t.common.cancel}</button>
            <button type="button" className="btn btn-primary" onClick={saveRule}>{t.common.save}</button>
          </div>
        </div>
      </Drawer>
    </div>
  );
}
