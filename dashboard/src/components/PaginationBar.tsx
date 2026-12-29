import { ChevronLeft, ChevronRight } from 'lucide-react';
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
  const totalPages = Math.max(1, Math.ceil(count / Math.max(1, limit)));
  const start = (page - 1) * limit + 1;
  const end = Math.min(page * limit, count);
  const range = t.pagination.range
    .replace('{start}', fmtNum(start))
    .replace('{end}', fmtNum(end))
    .replace('{count}', fmtNum(count))
    .replace('{page}', fmtNum(page))
    .replace('{pages}', fmtNum(totalPages));

  return (
    <nav
      aria-label={t.pagination.label.replace('{name}', label)}
      className="pt-3 flex flex-wrap items-center justify-between gap-2.5"
    >
      <span className="t-sm text-ink-2 tabular-nums" aria-live="polite">
        {range}
      </span>
      <div className="inline-flex items-center gap-1.5">
        <button
          type="button"
          className="btn min-h-8"
          disabled={page <= 1}
          onClick={() => onPageChange(page - 1)}
        >
          <ChevronLeft className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
          <span>{t.pagination.previous}</span>
        </button>
        <button
          type="button"
          className="btn min-h-8"
          disabled={!hasnext}
          onClick={() => onPageChange(page + 1)}
        >
          <span>{t.pagination.next}</span>
          <ChevronRight className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
        </button>
      </div>
    </nav>
  );
}
