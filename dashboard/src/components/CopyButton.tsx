import { useState } from 'react';
import { Check, Copy } from 'lucide-react';
import { useI18n } from '../lib/i18n';
import { useToast } from './Toast';

interface CopyButtonProps {
  value: string;
  label?: string;
  toastMessage?: string;
}

export function CopyButton({ value, label, toastMessage }: CopyButtonProps) {
  const { t } = useI18n();
  const [copied, setCopied] = useState(false);
  const notify = useToast();

  const onCopy = async () => {
    try {
      if (navigator.clipboard?.writeText) {
        await navigator.clipboard.writeText(value);
      } else {
        const ta = document.createElement('textarea');
        ta.value = value;
        ta.style.position = 'fixed';
        ta.style.opacity = '0';
        document.body.appendChild(ta);
        ta.select();
        document.execCommand('copy');
        ta.remove();
      }
      setCopied(true);
      notify(toastMessage ?? t.common.copiedToast);
      window.setTimeout(() => setCopied(false), 1400);
    } catch {
      notify(t.common.copyUnavailable, 'error');
    }
  };

  return (
    <button type="button" className="btn btn-subtle" onClick={onCopy}>
      {copied ? <Check className="w-3.5 h-3.5 text-ok" /> : <Copy className="w-3.5 h-3.5" />}
      <span>{copied ? t.common.copied : (label ?? t.common.copy)}</span>
    </button>
  );
}
