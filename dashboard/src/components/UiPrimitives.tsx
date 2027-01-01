import type { ReactNode } from 'react';

export function SectionHead({
  title,
  subtitle,
  actions,
}: {
  title: string;
  subtitle?: string;
  actions?: ReactNode;
}) {
  return (
    <div className="flex flex-wrap items-end justify-between gap-3 mb-5">
      <div className="min-w-0">
        <h1 className="t-display font-bold text-ink-1">{title}</h1>
        {subtitle ? <p className="t-sm text-ink-2 mt-1 max-w-[65ch]">{subtitle}</p> : null}
      </div>
      {actions ? <div className="flex flex-wrap items-center gap-2">{actions}</div> : null}
    </div>
  );
}

export function Panel({
  title,
  subtitle,
  actions,
  children,
  className = '',
}: {
  title?: string;
  subtitle?: string;
  actions?: ReactNode;
  children: ReactNode;
  className?: string;
}) {
  return (
    <section className={`bg-surface border border-line rounded-lg p-5 min-w-0 ${className}`.trim()}>
      {title ? (
        <div className="flex flex-wrap items-start justify-between gap-3 mb-4">
          <div className="min-w-[12rem] flex-1">
            <h2 className="t-heading font-semibold text-ink-1">{title}</h2>
            {subtitle ? <p className="t-sm text-ink-2 mt-0.5 max-w-[96ch]">{subtitle}</p> : null}
          </div>
          {actions ? <div className="flex flex-wrap items-center gap-2 shrink-0">{actions}</div> : null}
        </div>
      ) : null}
      {children}
    </section>
  );
}

export type StatusTone = 'ok' | 'warn' | 'danger' | 'neutral';

const TONE_CLASS: Record<StatusTone, string> = {
  ok: 'text-ok',
  warn: 'text-warn',
  danger: 'text-danger',
  neutral: 'text-ink-2',
};

export function StatusTag({ label, tone = 'neutral' }: { label: string; tone?: StatusTone }) {
  return (
    <span className={`inline-flex items-center gap-1.5 t-sm font-semibold whitespace-nowrap ${TONE_CLASS[tone]}`}>
      <span className="w-1.5 h-1.5 rounded-full bg-current shrink-0" aria-hidden="true" />
      <span>{label}</span>
    </span>
  );
}

export function Field({
  label,
  children,
  className = '',
}: {
  label: string;
  children: ReactNode;
  className?: string;
}) {
  return (
    <label className={`flex flex-col gap-1 min-w-0 ${className}`.trim()}>
      <span className="t-sm font-medium text-ink-2">{label}</span>
      {children}
    </label>
  );
}

export interface KvEntry {
  label: string;
  value: string;
  mono?: boolean;
  numeric?: boolean;
}

export function KvGrid({ items, cols = 3 }: { items: KvEntry[]; cols?: 2 | 3 }) {
  return (
    <div
      className={[
        'grid border-t border-line',
        cols === 2 ? 'grid-cols-1 sm:grid-cols-2' : 'grid-cols-2 sm:grid-cols-3',
      ].join(' ')}
    >
      {items.map((item) => (
        <div key={item.label} className="py-2.5 pr-3 border-b border-line min-w-0">
          <span className="block t-sm text-ink-2">{item.label}</span>
          <strong
            title={item.value}
            className={[
              'block t-body font-semibold text-ink-1 mt-0.5 truncate',
              item.mono ? 'font-mono' : '',
              item.numeric ? 'tabular-nums' : '',
            ].join(' ')}
          >
            {item.value}
          </strong>
        </div>
      ))}
    </div>
  );
}

export function ToggleSwitch({
  label,
  ariaLabel,
  description,
  checked,
  onChange,
  disabled = false,
}: {
  label: string;
  ariaLabel?: string;
  description?: string;
  checked: boolean;
  onChange: (next: boolean) => void;
  disabled?: boolean;
}) {
  return (
    <div className={`flex items-center ${label || description ? 'justify-between gap-4' : 'justify-start'} py-1.5 min-w-0`}>
      {label || description ? (
        <div className="min-w-0">
          {label ? <div className="t-body font-medium text-ink-1">{label}</div> : null}
          {description ? <div className="t-sm text-ink-2">{description}</div> : null}
        </div>
      ) : null}
      <button
        type="button"
        role="switch"
        aria-checked={checked}
        aria-label={ariaLabel || label}
        disabled={disabled}
        onClick={() => onChange(!checked)}
        className={[
          'relative inline-flex h-6 w-11 shrink-0 items-center rounded-full border cursor-pointer tr-color',
          checked ? 'bg-accent border-accent' : 'bg-subtle border-line-strong',
          disabled ? 'opacity-50 cursor-not-allowed' : '',
        ].join(' ')}
      >
        <span
          aria-hidden="true"
          className={[
            'inline-block h-4 w-4 rounded-full bg-surface tr-transform shadow-[0_1px_2px_rgba(18,23,29,0.2)]',
            checked ? 'translate-x-5' : 'translate-x-0.5',
          ].join(' ')}
        />
      </button>
    </div>
  );
}
