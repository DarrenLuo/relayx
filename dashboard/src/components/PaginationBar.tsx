import { fmtNum } from '../lib/format';
import { useI18n } from '../lib/i18n';
import type { PaginationMeta } from '../types/api';

interface PaginationBarProps extends PaginationMeta {
  label: string;
  onPageChange: (page: number) => void;
}

export function PaginationBar({ page, limit, count, hasnext, label, onPageChange }: PaginationBarProps) {
  const { t } = useI18n();
  if (count === 0) return null;
  const start = (page - 1) * limit + 1;
  const end = Math.min(page * limit, count);
  const range = t.pagination.range
    .replace('{start}', fmtNum(start))
    .replace('{end}', fmtNum(end))
    .replace('{count}', fmtNum(count))
    .replace('{page}', fmtNum(page));

  return (
    <nav
      aria-label={t.pagination.label.replace('{name}', label)}
      className="mt-3 pt-3 border-t border-line flex flex-wrap items-center justify-between gap-2"
    >
      <span className="t-sm text-ink-2 tabular-nums" aria-live="polite">{range}</span>
      <div className="flex gap-2">
        <button type="button" className="btn" disabled={page === 1} onClick={() => onPageChange(page - 1)}>
          {t.pagination.previous}
        </button>
        <button type="button" className="btn" disabled={!hasnext} onClick={() => onPageChange(page + 1)}>
          {t.pagination.next}
        </button>
      </div>
    </nav>
  );
}
