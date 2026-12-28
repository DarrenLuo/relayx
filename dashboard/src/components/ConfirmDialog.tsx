import { createContext, useCallback, useContext, useEffect, useRef, useState, type ReactNode } from 'react';
import { useI18n } from '../lib/i18n';

export interface ConfirmRequest {
  title: string;
  message: string;
  confirmLabel?: string;
  danger?: boolean;
}

type ConfirmFn = (req: ConfirmRequest) => Promise<boolean>;

const ConfirmContext = createContext<ConfirmFn>(async () => true);

export function ConfirmProvider({ children }: { children: ReactNode }) {
  const { t } = useI18n();
  const [request, setRequest] = useState<ConfirmRequest | null>(null);
  const resolverRef = useRef<((val: boolean) => void) | null>(null);
  const dialogRef = useRef<HTMLDialogElement | null>(null);

  const confirm = useCallback<ConfirmFn>((req) => {
    return new Promise<boolean>((resolve) => {
      resolverRef.current?.(false);
      resolverRef.current = resolve;
      setRequest(req);
    });
  }, []);

  const settle = useCallback((result: boolean) => {
    const resolve = resolverRef.current;
    if (!resolve) return;
    resolverRef.current = null;
    if (dialogRef.current?.open) dialogRef.current.close();
    setRequest(null);
    resolve(result);
  }, []);

  useEffect(() => {
    const dlg = dialogRef.current;
    if (!dlg || !request) return;
    if (!dlg.open) dlg.showModal();
  }, [request]);

  useEffect(() => () => {
    resolverRef.current?.(false);
    resolverRef.current = null;
  }, []);

  return (
    <ConfirmContext.Provider value={confirm}>
      {children}
      <dialog
        ref={dialogRef}
        {...({ closedby: 'any' } as Record<string, string>)}
        className="native-dialog native-modal"
        aria-labelledby="confirm-dialog-title"
        onClose={(e) => {
          if (request && !e.currentTarget.open) settle(false);
        }}
        onCancel={(e) => {
          e.preventDefault();
          settle(false);
        }}
        onClick={(e) => {
          const dlg = dialogRef.current;
          if (!dlg || e.target !== dlg || 'closedBy' in HTMLDialogElement.prototype) return;
          const rect = dlg.getBoundingClientRect();
          const inside = rect.top <= e.clientY && e.clientY <= rect.bottom && rect.left <= e.clientX && e.clientX <= rect.right;
          if (!inside) settle(false);
        }}
      >
        {request ? (
          <div>
            <div className="px-5 py-4 border-b border-line">
              <h2 id="confirm-dialog-title" className="t-heading font-semibold text-ink-1">
                {request.title}
              </h2>
            </div>
            <p className="px-5 py-4 t-body text-ink-2">{request.message}</p>
            <div className="flex justify-end gap-2 px-5 py-3 border-t border-line bg-subtle rounded-b-lg">
              <button type="button" className="btn" onClick={() => settle(false)}>
                {t.common.cancel}
              </button>
              <button
                type="button"
                className={request.danger ? 'btn btn-danger' : 'btn btn-primary'}
                onClick={() => settle(true)}
              >
                {request.confirmLabel || t.common.confirm}
              </button>
            </div>
          </div>
        ) : null}
      </dialog>
    </ConfirmContext.Provider>
  );
}

export function useConfirm(): ConfirmFn {
  return useContext(ConfirmContext);
}
