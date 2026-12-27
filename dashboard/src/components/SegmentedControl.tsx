export interface SegmentOption<T extends string> {
  value: T;
  label: string;
}

interface SegmentedControlProps<T extends string> {
  options: SegmentOption<T>[];
  value: T;
  onChange: (value: T) => void;
  ariaLabel: string;
  className?: string;
}

export function SegmentedControl<T extends string>({
  options,
  value,
  onChange,
  ariaLabel,
  className = '',
}: SegmentedControlProps<T>) {
  return (
    <div
      role="radiogroup"
      aria-label={ariaLabel}
      className={`${className.includes('hidden') ? '' : 'inline-flex'} items-center bg-subtle border border-line rounded-md p-0.5 ${className}`.trim()}
    >
      {options.map((opt) => {
        const active = opt.value === value;
        return (
          <button
            key={opt.value}
            type="button"
            role="radio"
            aria-checked={active}
            onClick={() => onChange(opt.value)}
            className={[
              'px-2 sm:px-2.5 py-1 rounded-[4px] t-sm whitespace-nowrap cursor-pointer tr-color',
              active
                ? 'bg-surface text-ink-1 font-semibold shadow-[0_1px_2px_rgba(18,23,29,0.08)]'
                : 'text-ink-2 font-medium hover:text-ink-1',
            ].join(' ')}
          >
            {opt.label}
          </button>
        );
      })}
    </div>
  );
}
