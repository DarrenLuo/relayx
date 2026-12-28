import { useEffect, useRef, type ReactNode } from 'react';
import { X } from 'lucide-react';
import { useI18n } from '../lib/i18n';

interface DrawerProps {
  open: boolean;
  title: string;
  subtitle?: string;
  onClose: () => void;
  children: ReactNode;
}

export function Drawer({ open, title, subtitle, onClose, children }: DrawerProps) {
  const { t } = useI18n();
  const ref = useRef<HTMLDialogElement | null>(null);

  useEffect(() => {
    const dlg = ref.current;
    if (!dlg) return;
    if (open && !dlg.open) dlg.showModal();
    else if (!open && dlg.open) dlg.close();
  }, [open]);

  return (
    <dialog
      ref={ref}
      {...({ closedby: 'any' } as Record<string, string>)}
      className="native-dialog native-drawer"
      aria-labelledby="drawer-heading"
      onClose={(e) => {
        if (open && e.target === e.currentTarget && !e.currentTarget.open) onClose();
      }}
      onCancel={(e) => {
        e.preventDefault();
        onClose();
      }}
      onClick={(e) => {
        const dlg = ref.current;
        if (!dlg || e.target !== dlg || 'closedBy' in HTMLDialogElement.prototype) return;
        const rect = dlg.getBoundingClientRect();
        const inside = rect.top <= e.clientY && e.clientY <= rect.bottom && rect.left <= e.clientX && e.clientX <= rect.right;
        if (!inside) onClose();
      }}
    >
      {open ? (
        <>
          <div className="flex items-start justify-between gap-3 px-5 py-4 border-b border-line shrink-0">
            <div className="min-w-0">
              <h2 id="drawer-heading" className="t-heading font-semibold text-ink-1 truncate">
                {title}
              </h2>
              {subtitle ? <p className="t-sm text-ink-2 mt-0.5">{subtitle}</p> : null}
            </div>
            <button type="button" className="btn btn-ghost px-2 py-1" onClick={onClose} aria-label={t.dialogs.closeDrawer}>
              <X className="w-4 h-4" />
            </button>
          </div>
          <div className="p-5 overflow-y-auto flex-1">{children}</div>
        </>
      ) : null}
    </dialog>
  );
}
