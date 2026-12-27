import { useCallback, useState } from 'react';
import { ArrowDown, ArrowUp, Plus } from 'lucide-react';
import { api, usePoll } from '../../lib/api';
import { encPath, fmtJson, fmtNum } from '../../lib/format';
import { useI18n } from '../../lib/i18n';
import type {
  MessageTransformRule,
  SchemaInfo,
  TransformOpSpec,
  TransformTestResult,
  ValidationFailureAction,
} from '../../types/api';
import { useConfirm } from '../../components/ConfirmDialog';
import { Drawer } from '../../components/Drawer';
import { EmptyState } from '../../components/EmptyState';
import { useToast } from '../../components/Toast';
import { Field, KvGrid, Panel, StatusTag, ToggleSwitch, type StatusTone } from '../../components/UiPrimitives';
import {
  TransformStepBuilder,
  extractList,
  extractTransformPreview,
  normalizeOp,
  opSummary,
  parseUserProps,
  reorderPipelineRule,
  serializeStep,
} from './TransformStepBuilder';

interface TransformDraft {
  editing: string | null;
  name: string;
  description: string;
  topics: string;
  failure_action: ValidationFailureAction;
  enable: boolean;
  steps: TransformOpSpec[];
}

const EMPTY_DRAFT: TransformDraft = {
  editing: null,
  name: '',
  description: '',
  topics: 'sensors/#',
  failure_action: 'drop',
  enable: true,
  steps: [{ op: 'decode_json' }, { op: 'set_field', path: 'processed', value: true }, { op: 'encode_json' }],
};

const buildBody = (r: MessageTransformRule, enableOverride?: boolean) => ({
  name: r.name,
  description: r.description || '',
  enable: enableOverride ?? r.enable,
  topics: r.topics,
  failure_action: r.failure_action,
  operations: (r.operations || []).map((o) => serializeStep(normalizeOp(o))),
});

export function MessageTransformPanel({ pollMs, refreshSeq }: { pollMs: number; refreshSeq: number }) {
  const { t } = useI18n();
  const confirm = useConfirm();
  const notify = useToast();

  const [rules, setRules] = useState<MessageTransformRule[]>([]);
  const [schemas, setSchemas] = useState<SchemaInfo[]>([]);
  const [drawerOpen, setDrawerOpen] = useState(false);
  const [draft, setDraft] = useState<TransformDraft>(EMPTY_DRAFT);
  const [dry, setDry] = useState<{
    rule: string; topic: string; qos: number; retain: boolean; propsText: string; payload: string;
    state: 'idle' | 'ok' | 'fail'; result: TransformTestResult | null; body: string;
  }>({
    rule: '', topic: 'sensors/room1/temp', qos: 1, retain: false,
    propsText: 'source=edge-gw', payload: '{"temp": 24.8, "debug": true}',
    state: 'idle', result: null, body: '',
  });

  const load = useCallback(async (signal?: AbortSignal) => {
    const [rRes, sRes] = await Promise.all([
      api<unknown>('/api/v5/message_transformation', { signal }).catch(() => []),
      api<unknown>('/api/v5/schemas', { signal }).catch(() => []),
    ]);
    const list = extractList<MessageTransformRule>(rRes);
    setRules(list);
    setSchemas(extractList<SchemaInfo>(sRes));
    setDry((cur) => (!cur.rule && list[0] ? { ...cur, rule: list[0].name } : cur));
  }, []);

  const reload = usePoll(load, pollMs, true, refreshSeq);

  const actionMeta = (act: ValidationFailureAction): { label: string; tone: StatusTone } =>
    act === 'disconnect' ? { label: t.pipelines.actDisconnect, tone: 'danger' }
      : act === 'ignore' ? { label: t.pipelines.actIgnore, tone: 'neutral' }
      : { label: t.pipelines.actDrop, tone: 'warn' };

  const openCreate = () => { setDraft(EMPTY_DRAFT); setDrawerOpen(true); };
  const openEdit = (r: MessageTransformRule) => {
    setDraft({
      editing: r.name, name: r.name, description: r.description || '',
      topics: (r.topics || []).join(', '), failure_action: r.failure_action || 'drop',
      enable: r.enable, steps: (r.operations || []).map(normalizeOp),
    });
    setDrawerOpen(true);
  };

  const saveRule = async () => {
    const name = draft.name.trim();
    const topics = draft.topics.split(',').map((s) => s.trim()).filter(Boolean);
    if (!name) return notify(t.pipelines.nameRequired, 'error');
    if (!topics.length) return notify(t.pipelines.topicsRequired, 'error');
    if (!draft.steps.length) return notify(t.pipelines.stepsRequired, 'error');
    const body = { name, description: draft.description.trim(), enable: draft.enable, topics, failure_action: draft.failure_action, operations: draft.steps.map(serializeStep) };
    try {
      await api(draft.editing ? `/api/v5/message_transformation/${encPath(draft.editing)}` : '/api/v5/message_transformation', {
        method: draft.editing ? 'PUT' : 'POST', body: JSON.stringify(body),
      });
      setDrawerOpen(false);
      notify(t.pipelines.saved);
      reload();
    } catch (err) { notify(err instanceof Error ? err.message : t.pipelines.saveFailed, 'error'); }
  };

  const toggleRule = async (r: MessageTransformRule) => {
    try {
      await api(`/api/v5/message_transformation/${encPath(r.name)}`, { method: 'PUT', body: JSON.stringify(buildBody(r, !r.enable)) });
      notify(t.pipelines.updated);
      reload();
    } catch (err) { notify(err instanceof Error ? err.message : t.pipelines.updateFailed, 'error'); }
  };

  const moveRule = async (idx: number, dir: -1 | 1) => {
    try {
      await reorderPipelineRule('/api/v5/message_transformation', rules.map((r) => r.name), idx, dir);
      notify(t.pipelines.reordered);
      reload();
    } catch (err) { notify(err instanceof Error ? err.message : t.pipelines.reorderFailed, 'error'); }
  };

  const deleteRule = async (name: string) => {
    const ok = await confirm({ title: t.pipelines.deleteTxTitle, message: `${t.pipelines.deleteTxMsg} (${name})`, confirmLabel: t.common.delete, danger: true });
    if (!ok) return;
    try {
      await api(`/api/v5/message_transformation/${encPath(name)}`, { method: 'DELETE' });
      notify(t.pipelines.deleted);
      reload();
    } catch (err) { notify(err instanceof Error ? err.message : t.pipelines.deleteFailed, 'error'); }
  };

  const runDryRun = async () => {
    const selected = rules.find((r) => r.name === dry.rule);
    if (!selected) return notify(t.pipelines.selectRuleHint, 'error');
    try {
      const res = await api<TransformTestResult>('/api/v5/message_transformation/test', {
        method: 'POST',
        body: JSON.stringify({
          rule: buildBody(selected),
          message: { topic: dry.topic, payload: dry.payload, qos: dry.qos, retain: dry.retain, user_props: parseUserProps(dry.propsText) },
        }),
      });
      const pv = extractTransformPreview(res);
      setDry((cur) => ({ ...cur, state: pv.ok ? 'ok' : 'fail', result: res, body: fmtJson(res) }));
    } catch (err) {
      const msg = err instanceof Error ? err.message : t.pipelines.dryRunFailed;
      setDry((cur) => ({ ...cur, state: 'fail', result: null, body: msg }));
      notify(msg, 'error');
    }
  };

  const preview = dry.result ? extractTransformPreview(dry.result) : null;

  return (
    <div className="flex flex-col gap-5">
      <Panel
        title={t.pipelines.txTitle}
        subtitle={t.pipelines.txSub}
        actions={<button type="button" className="btn btn-primary" onClick={openCreate}><Plus className="w-3.5 h-3.5" /><span>{t.pipelines.newTxRule}</span></button>}
      >
        {rules.length ? (
          <div className="overflow-x-auto">
            <table className="data-table">
              <thead>
                <tr>
                  <th scope="col">{t.common.name}</th>
                  <th scope="col">{t.pipelines.topics}</th>
                  <th scope="col">{t.pipelines.stepsCol}</th>
                  <th scope="col">{t.pipelines.failureAction}</th>
                  <th scope="col">{t.pipelines.metricsCol}</th>
                  <th scope="col">{t.common.enabled}</th>
                  <th scope="col">{t.common.actions}</th>
                </tr>
              </thead>
              <tbody>
                {rules.map((r, idx) => {
                  const steps = (r.operations || []).map(normalizeOp);
                  const act = actionMeta(r.failure_action);
                  return (
                    <tr key={r.name}>
                      <td><div className="font-mono font-semibold">{r.name}</div>{r.description ? <div className="t-sm text-ink-2">{r.description}</div> : null}</td>
                      <td className="font-mono">{(r.topics || []).join(', ') || '-'}</td>
                      <td>
                        <div className="t-sm font-semibold tabular-nums">{steps.length} {t.pipelines.stepsCount}</div>
                        <div className="font-mono t-sm text-ink-2 max-w-[280px] truncate">{steps.map(opSummary).join(' -> ') || '-'}</div>
                      </td>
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
        ) : <EmptyState title={t.pipelines.noTxRules} description={t.pipelines.noTxRulesDesc} />}
      </Panel>

      <Panel
        title={t.pipelines.txTestTitle}
        subtitle={t.pipelines.txTestSub}
        actions={dry.state !== 'idle' ? <StatusTag label={dry.state === 'ok' ? t.pipelines.dryRunPass : t.pipelines.dryRunFail} tone={dry.state === 'ok' ? 'ok' : 'danger'} /> : null}
      >
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3 mb-3">
          <Field label={t.pipelines.ruleSelect}>
            <select value={dry.rule} onChange={(e) => setDry((c) => ({ ...c, rule: e.target.value }))}>
              {!rules.length ? <option value="">{t.common.none}</option> : null}
              {rules.map((r) => <option key={r.name} value={r.name}>{r.name}</option>)}
            </select>
          </Field>
          <Field label={t.pipelines.sampleTopic}><input className="font-mono" value={dry.topic} onChange={(e) => setDry((c) => ({ ...c, topic: e.target.value }))} /></Field>
          <Field label={t.pipelines.sampleQos}>
            <select value={String(dry.qos)} onChange={(e) => setDry((c) => ({ ...c, qos: Number(e.target.value) }))}>
              <option value="0">0</option><option value="1">1</option><option value="2">2</option>
            </select>
          </Field>
          <div className="flex items-end"><ToggleSwitch label={t.pipelines.sampleRetain} checked={dry.retain} onChange={(retain) => setDry((c) => ({ ...c, retain }))} /></div>
        </div>
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-3 mb-3">
          <Field label={t.pipelines.samplePayload}><textarea rows={3} value={dry.payload} onChange={(e) => setDry((c) => ({ ...c, payload: e.target.value }))} /></Field>
          <Field label={t.pipelines.sampleUserProps}><textarea rows={3} value={dry.propsText} onChange={(e) => setDry((c) => ({ ...c, propsText: e.target.value }))} placeholder={t.pipelines.sampleUserPropsHint} /></Field>
        </div>
        <div className="mb-3"><button type="button" className="btn btn-primary" disabled={!rules.length} onClick={runDryRun}>{t.pipelines.runDryRun}</button></div>
        {preview ? (
          <div className="mb-3">
            <KvGrid
              cols={2}
              items={[
                { label: t.pipelines.outTopic, value: preview.topic, mono: true },
                { label: t.pipelines.outQos, value: preview.qos, numeric: true },
                { label: t.pipelines.outRetain, value: preview.retain === null ? '-' : preview.retain ? t.common.yes : t.common.no },
                { label: t.pipelines.outProps, value: preview.propsStr, mono: true },
                { label: t.pipelines.outPayload, value: preview.payload, mono: true },
              ]}
            />
          </div>
        ) : null}
        <pre className="code-box">{dry.body || t.pipelines.dryRunIdle}</pre>
      </Panel>

      <Drawer
        open={drawerOpen}
        title={draft.editing ? t.pipelines.editTxRule : t.pipelines.newTxRule}
        subtitle={draft.editing ? `PUT /api/v5/message_transformation/${draft.editing}` : 'POST /api/v5/message_transformation'}
        onClose={() => setDrawerOpen(false)}
      >
        <div className="flex flex-col gap-3.5">
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <Field label={t.common.name}><input className="font-mono" disabled={Boolean(draft.editing)} value={draft.name} onChange={(e) => setDraft((d) => ({ ...d, name: e.target.value }))} placeholder={t.pipelines.namePlaceholder} /></Field>
            <Field label={t.common.description}><input value={draft.description} onChange={(e) => setDraft((d) => ({ ...d, description: e.target.value }))} placeholder={t.pipelines.descPlaceholder} /></Field>
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <Field label={t.pipelines.topics}><input className="font-mono" value={draft.topics} onChange={(e) => setDraft((d) => ({ ...d, topics: e.target.value }))} placeholder={t.pipelines.topicsPlaceholder} /></Field>
            <Field label={t.pipelines.failureAction}>
              <select value={draft.failure_action} onChange={(e) => setDraft((d) => ({ ...d, failure_action: e.target.value as ValidationFailureAction }))}>
                <option value="drop">{t.pipelines.actDrop}</option><option value="disconnect">{t.pipelines.actDisconnect}</option><option value="ignore">{t.pipelines.actIgnore}</option>
              </select>
            </Field>
          </div>
          <ToggleSwitch label={t.common.enabled} checked={draft.enable} onChange={(enable) => setDraft((d) => ({ ...d, enable }))} />
          <div className="pt-2 border-t border-line">
            <TransformStepBuilder steps={draft.steps} schemas={schemas} onChange={(steps) => setDraft((d) => ({ ...d, steps }))} />
          </div>
          <div className="flex justify-end gap-2 pt-3 border-t border-line">
            <button type="button" className="btn" onClick={() => setDrawerOpen(false)}>{t.common.cancel}</button>
            <button type="button" className="btn btn-primary" onClick={saveRule}>{t.common.save}</button>
          </div>
        </div>
      </Drawer>
    </div>
  );
}
