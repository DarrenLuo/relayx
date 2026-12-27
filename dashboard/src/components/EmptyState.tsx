import type { ReactNode } from 'react';

interface EmptyStateProps {
  title: string;
  description?: string;
  action?: ReactNode;
}

export function EmptyState({ title, description, action }: EmptyStateProps) {
  return (
    <div className="py-8 px-4 text-left border-t border-line">
      <p className="t-body font-medium text-ink-1">{title}</p>
      {description ? <p className="t-sm text-ink-2 mt-1 max-w-[60ch]">{description}</p> : null}
      {action ? <div className="mt-3">{action}</div> : null}
    </div>
  );
}
