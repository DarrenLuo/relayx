import { useState } from 'react';
import { ArrowDown, ArrowUp, Plus, Trash2 } from 'lucide-react';
import { api } from '../../lib/api';
import { encPath } from '../../lib/format';
import { useI18n } from '../../lib/i18n';
import type { SchemaInfo, TransformOpSpec, TransformOpType, TransformTestResult } from '../../types/api';
import { Field, ToggleSwitch } from '../../components/UiPrimitives';

const OP_LIST: TransformOpType[] = [
  'decode_json', 'decode_protobuf', 'decode_avro', 'set_field', 'copy_field',
  'rename_field', 'drop_field', 'set_topic', 'set_qos', 'set_retain', 'set_user_prop', 'encode_json',
];

const OP_ALIASES: Record<string, TransformOpType> = {
  set_json_field: 'set_field',
  copy_json_field: 'copy_field',
  rename_json_field: 'rename_field',
  remove_json_field: 'drop_field',
  rewrite_topic: 'set_topic',
  set_user_property: 'set_user_prop',
};

const STEP_DEFAULTS: Record<TransformOpType, () => TransformOpSpec> = {
  decode_json: () => ({ op: 'decode_json' }),
  decode_protobuf: () => ({ op: 'decode_protobuf', schema: '' }),
  decode_avro: () => ({ op: 'decode_avro', schema: '' }),
  set_field: () => ({ op: 'set_field', path: 'meta.source', value: 'relayx' }),
  copy_field: () => ({ op: 'copy_field', from: 'temp', to: 'temperature' }),
  rename_field: () => ({ op: 'rename_field', from: 'temp', to: 'temperature' }),
  drop_field: () => ({ op: 'drop_field', path: 'debug' }),
  set_topic: () => ({ op: 'set_topic', template: 'v2/${topic}' }),
  set_qos: () => ({ op: 'set_qos', qos: 1 }),
  set_retain: () => ({ op: 'set_retain', retain: false }),
  set_user_prop: () => ({ op: 'set_user_prop', key: 'env', value_template: 'prod' }),
  encode_json: () => ({ op: 'encode_json' }),
};

export function extractList<T>(res: unknown): T[] {
  if (Array.isArray(res)) return res as T[];
  if (res && typeof res === 'object' && 'data' in res && Array.isArray((res as { data?: unknown }).data)) {
    return (res as { data: T[] }).data;
  }
  return [];
}

export async function reorderPipelineRule(basePath: string, names: string[], idx: number, dir: -1 | 1): Promise<void> {
  const target = names[idx];
  const neighbor = names[idx + dir];
  if (!target || !neighbor) return;
  const next = [...names];
  next[idx] = neighbor;
  next[idx + dir] = target;
  try {
    await api(`${basePath}/reorder`, { method: 'POST', body: JSON.stringify({ order: next }) });
  } catch {
    const position = dir === -1 ? `before:${neighbor}` : `after:${neighbor}`;
    await api(`${basePath}/${encPath(target)}/move`, { method: 'POST', body: JSON.stringify({ position }) });
  }
}

export function normalizeOp(raw: TransformOpSpec | Record<string, unknown>): TransformOpSpec {
  const rec = raw as Record<string, unknown>;
  const rawOp = typeof rec.op === 'string' ? rec.op : '';
  const op = Object.hasOwn(OP_ALIASES, rawOp) ? OP_ALIASES[rawOp] : rawOp;
  if (!isKnownOp(op)) return { ...rec, op };
  const str = (k: string) => (typeof rec[k] === 'string' ? (rec[k] as string) : undefined);
  return {
    op,
    schema: str('schema') ?? str('schema_name'),
    path: str('path'),
    value: rec.value,
    from: str('from'),
    to: str('to'),
    template: str('template'),
    qos: typeof rec.qos === 'number' ? rec.qos : undefined,
    retain: typeof rec.retain === 'boolean' ? rec.retain : undefined,
    key: str('key'),
    value_template: str('value_template') ?? (op === 'set_user_prop' ? str('value') : undefined),
  };
}

export function serializeStep(s: TransformOpSpec): TransformOpSpec {
  if (!isKnownOp(s.op)) return { ...s };
  if (s.op === 'decode_protobuf' || s.op === 'decode_avro') return { op: s.op, schema: (s.schema || '').trim() };
  if (s.op === 'set_field') {
    const value = s.valueDraft === undefined ? s.value : parseFieldValue(s.valueDraft);
    return { op: s.op, path: (s.path || '').trim(), value: value === undefined ? '' : value };
  }
  if (s.op === 'copy_field' || s.op === 'rename_field') return { op: s.op, from: (s.from || '').trim(), to: (s.to || '').trim() };
  if (s.op === 'drop_field') return { op: s.op, path: (s.path || '').trim() };
  if (s.op === 'set_topic') return { op: s.op, template: (s.template || '').trim() };
  if (s.op === 'set_qos') return { op: s.op, qos: Number(s.qos ?? 0) };
  if (s.op === 'set_retain') return { op: s.op, retain: Boolean(s.retain) };
  if (s.op === 'set_user_prop') return { op: s.op, key: (s.key || '').trim(), value_template: s.value_template ?? '' };
  return { op: s.op };
}

export function opSummary(s: TransformOpSpec): string {
  if (s.op === 'decode_protobuf' || s.op === 'decode_avro') return `${s.op}(${s.schema || '?'})`;
  if (s.op === 'set_field') return `set(${s.path || '?'})`;
  if (s.op === 'copy_field') return `copy(${s.from || '?'}->${s.to || '?'})`;
  if (s.op === 'rename_field') return `rename(${s.from || '?'}->${s.to || '?'})`;
  if (s.op === 'drop_field') return `drop(${s.path || '?'})`;
  if (s.op === 'set_topic') return `topic(${s.template || '?'})`;
  if (s.op === 'set_qos') return `qos(${s.qos ?? 0})`;
  if (s.op === 'set_retain') return `retain(${s.retain ? 'true' : 'false'})`;
  if (s.op === 'set_user_prop') return `prop(${s.key || '?'})`;
  return s.op;
}

export function parseUserProps(text: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const line of text.split(/\r?\n/)) {
    const i = line.indexOf('=');
    if (i > 0 && line.slice(0, i).trim()) out[line.slice(0, i).trim()] = line.slice(i + 1).trim();
  }
  return out;
}

export function extractTransformPreview(res: TransformTestResult) {
  const rec = res as Record<string, unknown>;
  const msg = (res.message || (typeof res.transformed === 'object' && res.transformed !== null ? res.transformed : null)) as Record<string, unknown> | null;
  const ok = rec.ok === true || res.transformed === true || (typeof res.transformed === 'object' && res.transformed !== null) || res.outcome === 'transformed';
  let payload = '-';
  if (typeof rec.payload_utf8 === 'string') payload = rec.payload_utf8;
  else if (typeof msg?.payload === 'string') payload = msg.payload;
  else if (Array.isArray(msg?.payload)) payload = new TextDecoder().decode(new Uint8Array(msg.payload as number[]));
  const rawProps = msg?.user_props ?? msg?.user_properties;
  let propsStr = '-';
  if (Array.isArray(rawProps)) propsStr = rawProps.map((p) => (Array.isArray(p) ? `${String(p[0])}=${String(p[1])}` : String(p))).join(', ') || '-';
  else if (rawProps && typeof rawProps === 'object') propsStr = Object.entries(rawProps as Record<string, unknown>).map(([k, v]) => `${k}=${String(v)}`).join(', ') || '-';
  return { ok, topic: typeof msg?.topic === 'string' ? msg.topic : '-', qos: msg?.qos !== undefined ? String(msg.qos) : '-', retain: typeof msg?.retain === 'boolean' ? msg.retain : null, propsStr, payload };
}

function parseFieldValue(raw: string): unknown {
  try { return JSON.parse(raw) as unknown; } catch { return raw; }
}

function isKnownOp(op: string): op is TransformOpType {
  return OP_LIST.some((item) => item === op);
}

function fmtVal(value: unknown): string {
  if (value === undefined) return '';
  if (typeof value === 'string' && parseFieldValue(value) === value) return value;
  return JSON.stringify(value);
}

export function TransformStepBuilder({
  steps,
  schemas,
  onChange,
}: {
  steps: TransformOpSpec[];
  schemas: SchemaInfo[];
  onChange: (next: TransformOpSpec[]) => void;
}) {
  const { t } = useI18n();
  const [newOp, setNewOp] = useState<TransformOpType>('decode_json');

  const opLabels: Record<TransformOpType, string> = {
    decode_json: t.pipelines.opDecodeJson,
    decode_protobuf: t.pipelines.opDecodeProtobuf,
    decode_avro: t.pipelines.opDecodeAvro,
    set_field: t.pipelines.opSetField,
    copy_field: t.pipelines.opCopyField,
    rename_field: t.pipelines.opRenameField,
    drop_field: t.pipelines.opDropField,
    set_topic: t.pipelines.opSetTopic,
    set_qos: t.pipelines.opSetQos,
    set_retain: t.pipelines.opSetRetain,
    set_user_prop: t.pipelines.opSetUserProp,
    encode_json: t.pipelines.opEncodeJson,
  };

  const update = (idx: number, next: TransformOpSpec) => onChange(steps.map((s, i) => (i === idx ? next : s)));
  const move = (idx: number, dir: -1 | 1) => {
    const to = idx + dir;
    if (to < 0 || to >= steps.length) return;
    const copy = [...steps];
    [copy[idx], copy[to]] = [copy[to], copy[idx]];
    onChange(copy);
  };

  const pair = (la: string, va: string, pha: string, oa: (v: string) => void, lb: string, vb: string, phb: string, ob: (v: string) => void) => (
    <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
      <Field label={la}><input className="font-mono" value={va} onChange={(e) => oa(e.target.value)} placeholder={pha} /></Field>
      <Field label={lb}><input className="font-mono" value={vb} onChange={(e) => ob(e.target.value)} placeholder={phb} /></Field>
    </div>
  );

  const renderParams = (s: TransformOpSpec, i: number) => {
    if (!isKnownOp(s.op)) return <pre className="code-box">{JSON.stringify(s, null, 2)}</pre>;
    if (s.op === 'decode_json' || s.op === 'encode_json') return <p className="t-sm text-ink-3">{t.pipelines.opNoParams}</p>;
    if (s.op === 'decode_protobuf' || s.op === 'decode_avro') {
      return (
        <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
          <Field label={t.pipelines.schemaName}>
            <input className="font-mono" value={s.schema || ''} onChange={(e) => update(i, { ...s, schema: e.target.value })} placeholder={t.pipelines.schemaPlaceholder} />
          </Field>
          {schemas.length > 0 ? (
            <Field label={t.pipelines.schemaPick}>
              <select value={schemas.some((x) => x.name === s.schema) ? s.schema : ''} onChange={(e) => { if (e.target.value) update(i, { ...s, schema: e.target.value }); }}>
                <option value="">{t.common.none}</option>
                {schemas.map((x) => <option key={x.name} value={x.name}>{x.name} ({x.type})</option>)}
              </select>
            </Field>
          ) : null}
        </div>
      );
    }
    if (s.op === 'set_field') return pair(
      t.pipelines.fieldPath, s.path || '', 'meta.region', (path) => update(i, { ...s, path }),
      t.pipelines.fieldValue, s.valueDraft ?? fmtVal(s.value), '${clientid}', (valueDraft) => update(i, { ...s, valueDraft }),
    );
    if (s.op === 'copy_field' || s.op === 'rename_field') return pair(t.pipelines.fieldFrom, s.from || '', 'temp', (from) => update(i, { ...s, from }), t.pipelines.fieldTo, s.to || '', 'temperature_c', (to) => update(i, { ...s, to }));
    if (s.op === 'drop_field') return <Field label={t.pipelines.fieldPath}><input className="font-mono" value={s.path || ''} onChange={(e) => update(i, { ...s, path: e.target.value })} placeholder="debug.secret" /></Field>;
    if (s.op === 'set_topic') return <Field label={t.pipelines.topicTemplate}><input className="font-mono" value={s.template || ''} onChange={(e) => update(i, { ...s, template: e.target.value })} placeholder="v2/${topic}" /></Field>;
    if (s.op === 'set_qos') return <Field label={t.pipelines.sampleQos}><select value={String(s.qos ?? 0)} onChange={(e) => update(i, { ...s, qos: Number(e.target.value) })}><option value="0">0</option><option value="1">1</option><option value="2">2</option></select></Field>;
    if (s.op === 'set_retain') return <ToggleSwitch label={t.pipelines.retainFlag} checked={Boolean(s.retain)} onChange={(retain) => update(i, { ...s, retain })} />;
    return pair(t.pipelines.propKey, s.key || '', 'trace_source', (key) => update(i, { ...s, key }), t.pipelines.propValueTemplate, s.value_template || '', '${clientid}', (value_template) => update(i, { ...s, value_template }));
  };

  return (
    <div className="flex flex-col gap-3">
      <div className="grid grid-cols-1 sm:grid-cols-[1fr_auto] gap-2 items-end">
        <Field label={t.pipelines.stepsCol}>
          <select value={newOp} onChange={(e) => setNewOp(e.target.value as TransformOpType)}>
            {OP_LIST.map((op) => <option key={op} value={op}>{opLabels[op]}</option>)}
          </select>
        </Field>
        <button type="button" className="btn" onClick={() => onChange([...steps, STEP_DEFAULTS[newOp]()])}>
          <Plus className="w-3.5 h-3.5" />
          <span>{t.pipelines.addStep}</span>
        </button>
      </div>
      {steps.length === 0 ? (
        <p className="t-sm text-ink-2 p-3 rounded-md bg-subtle border border-line">{t.pipelines.noSteps}</p>
      ) : (
        <div className="flex flex-col gap-2.5">
          {steps.map((step, idx) => (
            <div key={`${step.op}-${idx}`} className="p-3 rounded-md bg-subtle border border-line flex flex-col gap-2.5">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2 min-w-0 flex-1">
                  <span className="font-mono t-sm font-semibold text-ink-2 tabular-nums shrink-0">#{idx + 1}</span>
                  <select aria-label={t.pipelines.stepsCol} value={step.op} onChange={(e) => update(idx, STEP_DEFAULTS[e.target.value as TransformOpType]())}>
                    {!isKnownOp(step.op) && <option value={step.op} disabled>{step.op}</option>}
                    {OP_LIST.map((op) => <option key={op} value={op}>{opLabels[op]}</option>)}
                  </select>
                </div>
                <div className="inline-flex items-center gap-1 shrink-0">
                  <button type="button" className="btn btn-subtle px-2" disabled={idx === 0} aria-label={t.common.moveUp} onClick={() => move(idx, -1)}><ArrowUp className="w-3.5 h-3.5" /></button>
                  <button type="button" className="btn btn-subtle px-2" disabled={idx === steps.length - 1} aria-label={t.common.moveDown} onClick={() => move(idx, 1)}><ArrowDown className="w-3.5 h-3.5" /></button>
                  <button type="button" className="btn btn-danger px-2" aria-label={t.pipelines.removeStep} onClick={() => onChange(steps.filter((_, i) => i !== idx))}><Trash2 className="w-3.5 h-3.5" /></button>
                </div>
              </div>
              {renderParams(step, idx)}
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
