import { useEffect, useState } from 'react';
import { api } from '../../lib/api';
import { encPath, fmtJson } from '../../lib/format';
import { useI18n } from '../../lib/i18n';
import type { RuleInfo } from '../../types/api';
import { Drawer } from '../../components/Drawer';
import { SegmentedControl } from '../../components/SegmentedControl';
import { useToast } from '../../components/Toast';
import { Field } from '../../components/UiPrimitives';

export type RulePresetKey = 'temp' | 'repub' | 'webhook';

export const RULE_PRESETS: Record<
  RulePresetKey,
  { id: string; name: string; desc: string; sql: string; actions: string }
> = {
  temp: {
    id: 'rule_high_temp',
    name: 'High temperature alert',
    desc: 'Republish alerts when temperature exceeds 30',
    sql: 'SELECT payload.temp AS temperature, clientid, topic FROM "sensors/#" WHERE payload.temp > 30',
    actions: '[{"type": "republish", "topic": "alerts/${clientid}", "qos": 1}]',
  },
  repub: {
    id: 'rule_fanout',
    name: 'Telemetry fanout',
    desc: 'Forward device telemetry to processed namespace',
    sql: 'SELECT * FROM "devices/+/data"',
    actions: '[{"type": "republish", "topic": "processed/${clientid}", "qos": 0}]',
  },
  webhook: {
    id: 'rule_webhook',
    name: 'Webhook ingest',
    desc: 'Forward matching events to HTTP webhook',
    sql: 'SELECT payload, topic, clientid FROM "events/#"',
    actions: '[{"type": "webhook", "url": "http://127.0.0.1:9000/hook"}]',
  },
};

interface RuleDrawerProps {
  open: boolean;
  editing: RuleInfo | null;
  onClose: () => void;
  onSaved: () => void;
  onLoadDryRun: (sql: string) => void;
}

export function RuleDrawer({ open, editing, onClose, onSaved, onLoadDryRun }: RuleDrawerProps) {
  const { t } = useI18n();
  const [preset, setPreset] = useState<RulePresetKey>('temp');
  const [ruleId, setRuleId] = useState(RULE_PRESETS.temp.id);
  const [ruleName, setRuleName] = useState(t.rules.presetTempName);
  const [ruleDesc, setRuleDesc] = useState(t.rules.presetTempDesc);
  const [ruleSql, setRuleSql] = useState(RULE_PRESETS.temp.sql);
  const [ruleActions, setRuleActions] = useState(RULE_PRESETS.temp.actions);
  const [ruleEnable, setRuleEnable] = useState('true');
  const notify = useToast();

  const presetMeta = (key: RulePresetKey) =>
    key === 'temp'
      ? { name: t.rules.presetTempName, desc: t.rules.presetTempDesc }
      : key === 'repub'
        ? { name: t.rules.presetFanoutName, desc: t.rules.presetFanoutDesc }
        : { name: t.rules.presetWebhookName, desc: t.rules.presetWebhookDesc };

  useEffect(() => {
    if (!open) return;
    if (editing) {
      setRuleId(editing.id);
      setRuleName(editing.name);
      setRuleDesc(editing.description || '');
      setRuleSql(editing.sql);
      setRuleActions(fmtJson(editing.actions || []));
      setRuleEnable(String(editing.enable));
    } else {
      setPreset('temp');
      setRuleId(RULE_PRESETS.temp.id);
      setRuleName(t.rules.presetTempName);
      setRuleDesc(t.rules.presetTempDesc);
      setRuleSql(RULE_PRESETS.temp.sql);
      setRuleActions(RULE_PRESETS.temp.actions);
      setRuleEnable('true');
    }
  }, [open, editing, t.rules.presetTempName, t.rules.presetTempDesc]);

  const applyPreset = (key: RulePresetKey) => {
    setPreset(key);
    const p = RULE_PRESETS[key];
    const meta = presetMeta(key);
    if (!editing) setRuleId(p.id);
    setRuleName(meta.name);
    setRuleDesc(meta.desc);
    setRuleSql(p.sql);
    setRuleActions(p.actions);
  };

  const saveRule = async () => {
    try {
      const actions: unknown = JSON.parse(ruleActions);
      const body = {
        id: ruleId.trim(),
        name: ruleName.trim(),
        sql: ruleSql.trim(),
        actions,
        enable: ruleEnable === 'true',
        description: ruleDesc.trim(),
      };
      const path = editing ? `/api/v5/rules/${encPath(editing.id)}` : '/api/v5/rules';
      await api(path, { method: editing ? 'PUT' : 'POST', body: JSON.stringify(body) });
      notify(editing ? t.rules.updated : t.rules.deployed);
      onSaved();
      onClose();
    } catch (err) {
      notify(err instanceof Error ? err.message : t.rules.saveFailed, 'error');
    }
  };

  return (
    <Drawer
      open={open}
      title={editing ? t.rules.editTitle.replace('{id}', editing.id) : t.rules.newRuleTitle}
      subtitle={t.rules.drawerSub}
      onClose={onClose}
    >
      <div className="flex flex-col gap-4">
        {!editing ? (
          <div>
            <span className="block t-sm font-medium text-ink-2 mb-1.5">{t.rules.presetLabel}</span>
            <SegmentedControl
              ariaLabel={t.rules.presetLabel}
              value={preset}
              onChange={applyPreset}
              options={[
                { value: 'temp', label: t.rules.presetTemp },
                { value: 'repub', label: t.rules.presetFanout },
                { value: 'webhook', label: 'Webhook' },
              ]}
            />
          </div>
        ) : null}
        <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
          <Field label={t.rules.ruleId}>
            <input className="font-mono" value={ruleId} readOnly={Boolean(editing)} onChange={(e) => setRuleId(e.target.value)} />
          </Field>
          <Field label={t.common.status}>
            <select value={ruleEnable} onChange={(e) => setRuleEnable(e.target.value)}>
              <option value="true">{t.common.enabled}</option>
              <option value="false">{t.common.disabled}</option>
            </select>
          </Field>
        </div>
        <Field label={t.rules.ruleName}>
          <input value={ruleName} onChange={(e) => setRuleName(e.target.value)} />
        </Field>
        <Field label={t.common.description}>
          <input value={ruleDesc} onChange={(e) => setRuleDesc(e.target.value)} />
        </Field>
        <Field label={t.rules.emqxSql}>
          <textarea rows={4} value={ruleSql} onChange={(e) => setRuleSql(e.target.value)} />
        </Field>
        <Field label={t.rules.actionsJson}>
          <textarea rows={4} value={ruleActions} onChange={(e) => setRuleActions(e.target.value)} />
        </Field>
        <div className="flex items-center gap-2 pt-2 border-t border-line">
          <button type="button" className="btn btn-primary" onClick={saveRule}>
            {editing ? t.rules.updateRule : t.rules.deployRule}
          </button>
          <button
            type="button"
            className="btn"
            onClick={() => {
              onLoadDryRun(ruleSql);
              onClose();
            }}
          >
            {t.rules.loadDryRun}
          </button>
        </div>
      </div>
    </Drawer>
  );
}
