import { useEffect, useMemo, useState } from 'react';
import { api } from '../lib/api';
import {
  buildConfigPatch, editableConfig, parseConfigModel, STARTUP_KEYS, type RuntimeConfigModel,
} from '../lib/configDiff';
import { fmtJson } from '../lib/format';
import { useI18n } from '../lib/i18n';
import { SegmentedControl } from './SegmentedControl';
import { useToast } from './Toast';
import { Panel } from './UiPrimitives';
import { RuntimeConfigSections } from './RuntimeConfigSections';

interface RuntimeConfigEditorProps {
  serverConfig: Record<string, unknown> | null;
  onReload: () => void;
  onUpdated: (next: Record<string, unknown>) => void;
}

export function RuntimeConfigEditor({ serverConfig, onReload, onUpdated }: RuntimeConfigEditorProps) {
  const { t } = useI18n();
  const notify = useToast();
  const [mode, setMode] = useState<'form' | 'json'>('form');
  const [baseModel, setBaseModel] = useState<RuntimeConfigModel | null>(null);
  const [draft, setDraft] = useState<RuntimeConfigModel | null>(null);
  const [rawJson, setRawJson] = useState('');
  const [rawDirty, setRawDirty] = useState(false);
  const [saving, setSaving] = useState(false);

  const { patch, changeCount } = useMemo(() => {
    if (!baseModel || !draft) return { patch: {}, changeCount: 0 };
    return buildConfigPatch(baseModel, draft);
  }, [baseModel, draft]);

  useEffect(() => {
    if (!serverConfig) return;
    const parsed = parseConfigModel(serverConfig);
    setBaseModel(parsed);
    if (changeCount === 0 && !rawDirty) {
      setDraft(parsed);
      setRawJson(fmtJson(editableConfig(serverConfig)));
    }
  }, [serverConfig, changeCount, rawDirty]);

  const parseRawConfig = (): Record<string, unknown> => {
    const raw = JSON.parse(rawJson) as Record<string, unknown>;
    if (!raw || typeof raw !== 'object' || Array.isArray(raw)) throw new Error(t.configs.invalidJson);
    const overrides = raw.cluster_config ?? {};
    for (const key of STARTUP_KEYS) {
      if (key in raw || Object.hasOwn(overrides, key)) {
        throw new Error(`${key} — ${t.configs.secStartupSub}`);
      }
    }
    return raw;
  };

  const switchMode = (nextMode: 'form' | 'json') => {
    if (nextMode === mode) return;
    if (nextMode === 'json') {
      const merged = serverConfig ? { ...serverConfig, ...patch } : patch;
      setRawJson(fmtJson(editableConfig(merged)));
      setRawDirty(changeCount > 0);
      setMode('json');
      return;
    }
    try {
      setDraft(parseConfigModel({ ...serverConfig, ...parseRawConfig() }));
      setRawDirty(false);
      setMode('form');
    } catch (err) {
      notify(err instanceof Error ? err.message : t.configs.invalidJson, 'error');
    }
  };

  const resetEdits = () => {
    if (!serverConfig) return;
    const parsed = parseConfigModel(serverConfig);
    setBaseModel(parsed);
    setDraft(parsed);
    setRawJson(fmtJson(editableConfig(serverConfig)));
    setRawDirty(false);
  };

  const applyUpdate = async () => {
    setSaving(true);
    try {
      let body: Record<string, unknown>;
      if (mode === 'form') {
        if (changeCount === 0) {
          notify(t.configs.noConfigChanges);
          setSaving(false);
          return;
        }
        body = patch;
      } else {
        body = parseRawConfig();
      }
      const updated = await api<Record<string, unknown>>('/api/v5/configs', {
        method: 'PUT',
        body: JSON.stringify(body),
      });
      const parsed = parseConfigModel(updated);
      setBaseModel(parsed);
      setDraft(parsed);
      setRawJson(fmtJson(editableConfig(updated)));
      setRawDirty(false);
      onUpdated(updated);
      notify(t.configs.configUpdated);
    } catch (err) {
      notify(err instanceof Error ? err.message : t.configs.opFail, 'error');
    } finally {
      setSaving(false);
    }
  };

  const dirtyLabel =
    mode === 'form'
      ? changeCount > 0
        ? changeCount === 1
          ? t.configs.unsavedSingle
          : t.configs.unsavedMulti.replace('{count}', String(changeCount))
        : null
      : rawDirty
        ? t.configs.rawJsonEdited
        : null;

  return (
    <Panel
      title={t.configs.runtimeTitle}
      subtitle={t.configs.runtimeSub}
      actions={
        <>
          {dirtyLabel ? <span className="t-sm font-semibold text-warn tabular-nums">{dirtyLabel}</span> : null}
          <SegmentedControl
            ariaLabel={t.configs.editorModeAria}
            value={mode}
            onChange={switchMode}
            options={[
              { value: 'form', label: t.configs.modeForm },
              { value: 'json', label: t.configs.modeJson },
            ]}
          />
          <button
            type="button"
            className="btn"
            onClick={() => {
              resetEdits();
              onReload();
            }}
          >
            {t.common.reset}
          </button>
          <button type="button" disabled={saving} className="btn btn-primary" onClick={applyUpdate}>
            {saving ? t.configs.applying : t.configs.applyHotUpdate}
          </button>
        </>
      }
    >
      {mode === 'form' ? (
        draft ? (
          <RuntimeConfigSections draft={draft} onChange={setDraft} />
        ) : (
          <p className="t-sm text-ink-2 py-4">{t.configs.loadingConfig}</p>
        )
      ) : (
        <textarea
          aria-label={t.configs.modeJson}
          rows={14}
          value={rawJson}
          onChange={(e) => {
            setRawDirty(true);
            setRawJson(e.target.value);
          }}
        />
      )}
    </Panel>
  );
}
