import { useEffect, useMemo, useRef, useState } from 'react';
import { Search } from 'lucide-react';
import { useI18n } from '../lib/i18n';

export interface PaletteCommand {
  id: string;
  label: string;
  meta: string;
  run: () => void;
}

interface CommandPaletteProps {
  open: boolean;
  onClose: () => void;
  commands: PaletteCommand[];
}

export function CommandPalette({ open, onClose, commands }: CommandPaletteProps) {
  const { t } = useI18n();
  const dlgRef = useRef<HTMLDialogElement | null>(null);
  const inputRef = useRef<HTMLInputElement | null>(null);
  const [query, setQuery] = useState('');
  const [activeIdx, setActiveIdx] = useState(0);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return commands;
    return commands.filter((c) => `${c.label} ${c.meta}`.toLowerCase().includes(q));
  }, [commands, query]);

  useEffect(() => {
    const dlg = dlgRef.current;
    if (!dlg) return;
    if (open) {
      setQuery('');
      setActiveIdx(0);
      if (!dlg.open) dlg.showModal();
      window.setTimeout(() => inputRef.current?.focus(), 0);
    } else if (dlg.open) {
      dlg.close();
    }
  }, [open]);

  const execute = (idx: number) => {
    const cmd = filtered[idx];
    if (!cmd) return;
    onClose();
    cmd.run();
  };

  return (
    <dialog
      ref={dlgRef}
      {...({ closedby: 'any' } as Record<string, string>)}
      className="native-dialog native-cmd"
      aria-label={t.dialogs.paletteAria}
      onClose={(e) => {
        if (open && e.target === e.currentTarget && !e.currentTarget.open) onClose();
      }}
      onCancel={(e) => {
        e.preventDefault();
        onClose();
      }}
      onClick={(e) => {
        const dlg = dlgRef.current;
        if (!dlg || e.target !== dlg || 'closedBy' in HTMLDialogElement.prototype) return;
        const rect = dlg.getBoundingClientRect();
        const inside = rect.top <= e.clientY && e.clientY <= rect.bottom && rect.left <= e.clientX && e.clientX <= rect.right;
        if (!inside) onClose();
      }}
    >
      {open ? (
        <div>
          <div className="flex items-center gap-2.5 px-3.5 py-2.5 border-b border-line">
            <Search className="w-4 h-4 text-ink-3 shrink-0" />
            <input
              ref={inputRef}
              type="text"
              value={query}
              onChange={(e) => {
                setQuery(e.target.value);
                setActiveIdx(0);
              }}
              onKeyDown={(e) => {
                if (e.key === 'Escape') {
                  e.preventDefault();
                  onClose();
                } else if (e.key === 'ArrowDown') {
                  e.preventDefault();
                  if (filtered.length) setActiveIdx((i) => (i + 1) % filtered.length);
                } else if (e.key === 'ArrowUp') {
                  e.preventDefault();
                  if (filtered.length) setActiveIdx((i) => (i - 1 + filtered.length) % filtered.length);
                } else if (e.key === 'Enter') {
                  e.preventDefault();
                  execute(activeIdx);
                }
              }}
              placeholder={t.dialogs.palettePlaceholder}
              aria-label={t.dialogs.palettePlaceholder}
              className="!border-0 !bg-transparent !px-0 !py-1 focus-visible:!outline-none"
            />
            <kbd className="font-mono t-sm text-ink-3 border border-line-strong rounded px-1.5 bg-subtle">Esc</kbd>
          </div>
          <ul role="listbox" aria-label={t.dialogs.paletteAria} className="max-h-[340px] overflow-y-auto p-1.5">
            {filtered.length ? (
              filtered.map((cmd, idx) => (
                <li
                  key={cmd.id}
                  role="option"
                  aria-selected={idx === activeIdx}
                  onMouseEnter={() => setActiveIdx(idx)}
                  onClick={() => execute(idx)}
                  className={[
                    'flex items-center justify-between gap-3 px-2.5 py-2 rounded-md cursor-pointer t-body',
                    idx === activeIdx ? 'bg-accent-soft text-accent font-medium' : 'text-ink-1',
                  ].join(' ')}
                >
                  <span>{cmd.label}</span>
                  <span className="t-sm text-ink-2">{cmd.meta}</span>
                </li>
              ))
            ) : (
              <li className="px-3 py-5 t-sm text-ink-2">{t.dialogs.paletteEmpty}</li>
            )}
          </ul>
        </div>
      ) : null}
    </dialog>
  );
}
