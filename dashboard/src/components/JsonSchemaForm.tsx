import { useState } from 'react';
import { Eye, EyeOff } from 'lucide-react';
import { useI18n } from '../lib/i18n';
import type { JsonSchemaObject, JsonSchemaProperty } from '../types/api';
import { ToggleSwitch } from './UiPrimitives';

interface JsonSchemaFormProps {
  schema: JsonSchemaObject | null | undefined;
  value: Record<string, unknown>;
  onChange: (next: Record<string, unknown>) => void;
}

export function extractSchemaDefaults(schema: JsonSchemaObject | null | undefined): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  const props = schema?.properties;
  if (!props) return out;
  for (const [key, prop] of Object.entries(props)) {
    if (prop.default !== undefined) {
      out[key] = prop.default;
    } else if (prop.type === 'boolean') {
      out[key] = false;
    } else if (Array.isArray(prop.enum) && prop.enum.length > 0) {
      out[key] = prop.enum[0];
    } else if (prop.type === 'integer' || prop.type === 'number') {
      if (prop.minimum !== undefined) out[key] = prop.minimum;
    } else if (prop.type === 'string' || !prop.type) {
      out[key] = '';
    }
  }
  return out;
}

export function JsonSchemaForm({ schema, value, onChange }: JsonSchemaFormProps) {
  const { t } = useI18n();
  const [revealed, setRevealed] = useState<Record<string, boolean>>({});
  const props = schema?.properties;
  const requiredSet = new Set(schema?.required || []);

  if (!props || Object.keys(props).length === 0) {
    return <p className="t-sm text-ink-2 py-2">{t.grpcPlugins.noSchemaFields}</p>;
  }

  const updateKey = (key: string, nextVal: unknown) => {
    onChange({ ...value, [key]: nextVal });
  };

  const renderControl = (key: string, prop: JsonSchemaProperty) => {
    const raw = value[key] !== undefined ? value[key] : prop.default;
    const isPassword = prop.type === 'string' && prop.format === 'password';

    if (prop.type === 'boolean') {
      return null;
    }

    if (Array.isArray(prop.enum) && prop.enum.length > 0) {
      const strVal = raw !== undefined && raw !== null ? String(raw) : String(prop.enum[0]);
      return (
        <select
          value={strVal}
          onChange={(e) => {
            const matched = prop.enum?.find((opt) => String(opt) === e.target.value);
            updateKey(key, matched !== undefined ? matched : e.target.value);
          }}
        >
          {prop.enum.map((opt) => (
            <option key={String(opt)} value={String(opt)}>
              {String(opt)}
            </option>
          ))}
        </select>
      );
    }

    if (prop.type === 'integer' || prop.type === 'number') {
      const numStr = raw !== undefined && raw !== null ? String(raw) : '';
      return (
        <input
          type="number"
          className="font-mono tabular-nums"
          min={prop.minimum}
          max={prop.maximum}
          step={prop.type === 'integer' ? 1 : 'any'}
          value={numStr}
          placeholder={prop.placeholder}
          onChange={(e) => {
            const s = e.target.value;
            if (s === '') {
              updateKey(key, undefined);
            } else {
              const parsed = prop.type === 'integer' ? parseInt(s, 10) : Number(s);
              if (Number.isFinite(parsed)) updateKey(key, parsed);
            }
          }}
        />
      );
    }

    if (isPassword) {
      const shown = Boolean(revealed[key]);
      return (
        <div className="relative flex items-center">
          <input
            type={shown ? 'text' : 'password'}
            className="font-mono !pr-10"
            value={typeof raw === 'string' ? raw : ''}
            placeholder={prop.placeholder}
            onChange={(e) => updateKey(key, e.target.value)}
          />
          <button
            type="button"
            onClick={() => setRevealed((cur) => ({ ...cur, [key]: !cur[key] }))}
            aria-label={shown ? t.grpcPlugins.hideSecret : t.grpcPlugins.showSecret}
            className="absolute right-2 p-1 text-ink-2 hover:text-ink-1 cursor-pointer"
          >
            {shown ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
          </button>
        </div>
      );
    }

    if (prop.type === 'object' || prop.type === 'array') {
      const jsonStr = typeof raw === 'string' ? raw : raw !== undefined ? JSON.stringify(raw) : '';
      return (
        <textarea
          rows={2}
          className="font-mono"
          value={jsonStr}
          onChange={(e) => {
            const txt = e.target.value;
            try {
              updateKey(key, JSON.parse(txt) as unknown);
            } catch {
              updateKey(key, txt);
            }
          }}
        />
      );
    }

    return (
      <input
        type="text"
        className="font-mono"
        value={raw !== undefined && raw !== null ? String(raw) : ''}
        placeholder={prop.placeholder}
        onChange={(e) => updateKey(key, e.target.value)}
      />
    );
  };

  return (
    <div className="flex flex-col gap-3">
      {Object.entries(props).map(([key, prop]) => {
        const label = prop.title || key;
        const required = requiredSet.has(key);
        if (prop.type === 'boolean') {
          const checked = Boolean(value[key] !== undefined ? value[key] : prop.default);
          return (
            <div key={key} className="border-b border-line pb-2">
              <ToggleSwitch
                label={label}
                description={prop.description}
                checked={checked}
                onChange={(next) => updateKey(key, next)}
              />
            </div>
          );
        }
        return (
          <label key={key} className="flex flex-col gap-1 min-w-0">
            <span className="t-sm font-medium text-ink-2 flex items-center gap-1">
              <span>{label}</span>
              {required ? (
                <span className="text-danger font-semibold" title={t.grpcPlugins.requiredLabel}>
                  *
                </span>
              ) : null}
            </span>
            {renderControl(key, prop)}
            {prop.description ? <span className="t-sm text-ink-3">{prop.description}</span> : null}
          </label>
        );
      })}
    </div>
  );
}
