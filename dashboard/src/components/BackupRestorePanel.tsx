import { useMemo, useRef, useState, type DragEvent } from 'react';
import { AlertTriangle, Download, Upload } from 'lucide-react';
import { api } from '../lib/api';
import { fmtJson, fmtNum } from '../lib/format';
import { useI18n } from '../lib/i18n';
import type { BackupBundle } from '../types/api';
import { useConfirm } from './ConfirmDialog';
import { useToast } from './Toast';
import { KvGrid, Panel } from './UiPrimitives';

const MAX_IMPORT_BYTES = 64 * 1024 * 1024;

interface ParsedSummary {
  format: string;
  node: string;
  users: number;
  acls: number;
  rules: number;
  retained: number;
  valid: boolean;
  error?: string;
}

interface RestoreResult {
  status: 'ok' | 'partial' | 'failed';
  imported: Record<string, number | string>;
  errors: string[];
}

function restoreProblem(result: RestoreResult, labels: { partialRestore: string; failedRestore: string }): string {
  if (result.status === 'ok' && result.errors.length === 0) return '';
  const total = Object.values(result.imported).reduce<number>((sum, n) => sum + (typeof n === 'number' ? n : 0), 0);
  return (result.status === 'failed' || total === 0 ? labels.failedRestore : labels.partialRestore)
    .replace('{count}', fmtNum(total)).replace('{errors}', fmtNum(result.errors.length));
}

function summarizeBackupJson(raw: string): ParsedSummary | null {
  const trimmed = raw.trim();
  if (!trimmed) return null;
  try {
    const data = JSON.parse(trimmed) as Record<string, unknown>;
    if (!data || typeof data !== 'object' || Array.isArray(data)) throw new Error('Expected a backup object.');
    const isCrc = Boolean(data.snapshot && typeof data.snapshot === 'object' && !Array.isArray(data.snapshot) && data.crc32 !== undefined);
    const sections = ['users', 'acl_rules', 'banned', 'rules', 'auto_subscribe', 'topic_rewrite', 'schemas', 'retained'];
    const legacy = (typeof data.version === 'string' && typeof data.node === 'string') || sections.some((k) => Array.isArray(data[k]));
    if (!isCrc && (data.format ? data.format !== 'relayx_backup_v1' : !legacy)) {
      throw new Error('Unrecognized backup format.');
    }
    const src = (isCrc ? data.snapshot : data) as Record<string, unknown>;
    const len = (k: string) => {
      const val = src[k];
      if (Array.isArray(val)) return val.length;
      return typeof val === 'object' && val !== null ? Object.keys(val).length : 0;
    };
    return {
      format: isCrc ? 'CRC32 StorageBackup' : 'BrokerBackupBundle',
      node: typeof src.node === 'string' ? src.node : '-',
      users: len('users'),
      acls: len('acl_rules'),
      rules: len('rules'),
      retained: len('retained'),
      valid: true,
    };
  } catch (err) {
    return {
      format: '',
      node: '-',
      users: 0,
      acls: 0,
      rules: 0,
      retained: 0,
      valid: false,
      error: err instanceof Error ? err.message : undefined,
    };
  }
}

export function BackupRestorePanel() {
  const { t } = useI18n();
  const [exportedText, setExportedText] = useState('');
  const [restoreText, setRestoreText] = useState('');
  const [restoreFileName, setRestoreFileName] = useState<string | null>(null);
  const [restoreResult, setRestoreResult] = useState<RestoreResult | null>(null);
  const [restoring, setRestoring] = useState(false);
  const problem = restoreResult && restoreProblem(restoreResult, t.configs);
  const [dragActive, setDragActive] = useState(false);
  const fileRef = useRef<HTMLInputElement | null>(null);

  const confirm = useConfirm();
  const notify = useToast();

  const exportSummary = useMemo(() => summarizeBackupJson(exportedText), [exportedText]);
  const restoreSummary = useMemo(() => summarizeBackupJson(restoreText), [restoreText]);

  const exportBackup = async () => {
    try {
      const bundle = await api<BackupBundle>('/api/v5/data/export', { method: 'POST', body: '{}' });
      setExportedText(fmtJson(bundle));
      notify(t.configs.backupExported);
    } catch (err) {
      if (err instanceof DOMException && err.name === 'AbortError') return;
      notify(err instanceof Error ? err.message : t.configs.opFail, 'error');
    }
  };

  const downloadBackup = () => {
    if (!exportedText.trim()) {
      notify(t.configs.exportFirstErr, 'error');
      return;
    }
    const blob = new Blob([exportedText], { type: 'application/json' });
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = `relayx-backup-${Date.now()}.json`;
    a.click();
    window.setTimeout(() => URL.revokeObjectURL(a.href), 1000);
  };

  const loadFile = async (file: File) => {
    if (restoring) return;
    if (file.size > MAX_IMPORT_BYTES) {
      notify(t.configs.backupTooLarge, 'error');
      return;
    }
    try {
      const content = await file.text();
      setRestoreText(content);
      setRestoreFileName(file.name);
      setRestoreResult(null);
      notify(t.configs.fileLoaded.replace('{file}', file.name));
    } catch (err) {
      notify(err instanceof Error ? err.message : t.configs.opFail, 'error');
    }
  };

  const onDrop = async (e: DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    setDragActive(false);
    const file = e.dataTransfer.files?.[0];
    if (file) await loadFile(file);
  };

  const runRestore = async () => {
    const importPayload = restoreText.replace(/^\uFEFF/, '');
    if (new Blob([importPayload]).size > MAX_IMPORT_BYTES) {
      notify(t.configs.backupTooLarge, 'error');
      return;
    }
    if (!restoreSummary?.valid) {
      notify(restoreSummary?.error || t.configs.loadValidFirstErr, 'error');
      return;
    }
    const msg = t.configs.restoreConfirmMsg
      .replace('{users}', String(restoreSummary.users))
      .replace('{acls}', String(restoreSummary.acls))
      .replace('{rules}', String(restoreSummary.rules))
      .replace('{retained}', String(restoreSummary.retained))
      .replace('{format}', restoreSummary.format);
    const ok = await confirm({
      title: t.configs.restoreConfirmTitle,
      message: msg,
      confirmLabel: t.configs.restoreBtn,
      danger: true,
    });
    if (!ok || restoring) return;
    setRestoring(true);
    setRestoreResult(null);
    try {
      const res = await api<RestoreResult>('/api/v5/data/import', { method: 'POST', body: importPayload });
      const issue = restoreProblem(res, t.configs);
      setRestoreResult(res);
      if (issue) notify(issue, 'error');
      else notify(t.configs.backupRestored);
    } catch (err) {
      if (err instanceof DOMException && err.name === 'AbortError') return;
      notify(err instanceof Error ? err.message : t.configs.opFail, 'error');
    } finally {
      setRestoring(false);
    }
  };

  const dropTitle =
    restoreFileName === '__manual__' ? t.configs.manualEdit : restoreFileName || t.configs.dropHint;

  return (
    <Panel title={t.configs.backupTitle} subtitle={t.configs.backupSub}>
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="flex flex-col gap-3 min-w-0">
          <div>
            <h3 className="t-body font-semibold text-ink-1">{t.configs.exportHeading}</h3>
            <p className="t-sm text-ink-2 mt-0.5">{t.configs.exportDesc}</p>
          </div>
          <div className="flex flex-wrap gap-2">
            <button type="button" className="btn btn-primary" onClick={exportBackup}>
              {t.configs.exportBtn}
            </button>
            <button type="button" disabled={!exportedText} className="btn" onClick={downloadBackup}>
              <Download className="w-3.5 h-3.5" />
              <span>{t.configs.downloadJson}</span>
            </button>
          </div>
          {exportSummary?.valid ? (
            <KvGrid
              cols={3}
              items={[
                { label: t.configs.sourceNode, value: exportSummary.node, mono: true },
                { label: t.configs.usersCount, value: fmtNum(exportSummary.users), numeric: true },
                { label: t.configs.aclCount, value: fmtNum(exportSummary.acls), numeric: true },
                { label: t.configs.rulesCount, value: fmtNum(exportSummary.rules), numeric: true },
                { label: t.configs.retainedCount, value: fmtNum(exportSummary.retained), numeric: true },
                { label: t.configs.formatLabel, value: exportSummary.format },
              ]}
            />
          ) : (
            <p className="t-sm text-ink-2 py-2">{t.configs.exportHint}</p>
          )}
        </div>

        <div className="flex flex-col gap-3 min-w-0 lg:border-l lg:border-line lg:pl-6">
          <div>
            <h3 className="t-body font-semibold text-ink-1">{t.configs.restoreHeading}</h3>
            <p className="t-sm text-ink-2 mt-0.5">{t.configs.restoreDesc}</p>
          </div>

          <input
            ref={fileRef}
            type="file"
            accept=".json,application/json"
            className="hidden"
            onChange={async (e) => {
              const file = e.target.files?.[0];
              if (file) await loadFile(file);
              e.target.value = '';
            }}
          />

          <div
            onDragOver={(e) => { e.preventDefault(); setDragActive(true); }}
            onDragLeave={() => setDragActive(false)}
            onDrop={onDrop}
            className={[
              'border border-dashed rounded-md p-4 flex flex-wrap items-center justify-between gap-3 tr-color',
              dragActive ? 'border-accent bg-accent-soft' : 'border-line-strong bg-subtle',
            ].join(' ')}
          >
            <div className="min-w-0">
              <div className="t-body font-medium text-ink-1 truncate">{dropTitle}</div>
              <div className="t-sm text-ink-2">{t.configs.dropSub}</div>
            </div>
            <button type="button" disabled={restoring} className="btn" onClick={() => fileRef.current?.click()}>
              <Upload className="w-3.5 h-3.5" />
              <span>{t.configs.chooseFile}</span>
            </button>
          </div>

          {restoreSummary ? (
            restoreSummary.valid ? (
              <KvGrid
                cols={3}
                items={[
                  { label: t.configs.formatLabel, value: restoreSummary.format },
                  { label: t.configs.usersCount, value: fmtNum(restoreSummary.users), numeric: true },
                  { label: t.configs.aclCount, value: fmtNum(restoreSummary.acls), numeric: true },
                  { label: t.configs.rulesCount, value: fmtNum(restoreSummary.rules), numeric: true },
                  { label: t.configs.retainedCount, value: fmtNum(restoreSummary.retained), numeric: true },
                  { label: t.configs.sourceNode, value: restoreSummary.node, mono: true },
                ]}
              />
            ) : (
              <div role="alert" className="callout-danger t-sm flex items-start gap-2 break-words">
                <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" aria-hidden="true" />
                <span>{t.configs.invalidBackup}: {restoreSummary.error || t.configs.invalidJson}</span>
              </div>
            )
          ) : null}

          <div>
            <button
              type="button"
              disabled={restoring || !restoreSummary?.valid}
              className="btn btn-danger"
              onClick={runRestore}
            >
              {t.configs.restoreBtn}
            </button>
          </div>

          {problem && restoreResult && (
            <div role="alert" className="callout-danger t-sm flex flex-col gap-1.5 break-words">
              <div className="flex items-start gap-2 font-semibold">
                <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" aria-hidden="true" />
                <span>{problem}</span>
              </div>
              {restoreResult.errors.length > 0 && (
                <ul className="list-disc pl-6 space-y-1 max-h-40 overflow-y-auto font-mono text-[0.78rem]">
                  {restoreResult.errors.map((error, index) => <li key={index}>{error}</li>)}
                </ul>
              )}
            </div>
          )}
          {restoreResult ? <pre className="code-box">{fmtJson(restoreResult.imported)}</pre> : null}
        </div>
      </div>

      <details className="mt-5 pt-4 border-t border-line">
        <summary className="t-sm font-semibold text-ink-2 cursor-pointer select-none hover:text-ink-1">
          {t.configs.inspectRaw}
        </summary>
        <div className="mt-3 flex flex-col gap-2">
          <button type="button" className="btn self-start" disabled={!exportedText || restoring} onClick={() => {
            setRestoreText(exportedText);
            setRestoreFileName('__manual__');
            setRestoreResult(null);
          }}>{t.configs.useExport}</button>
          <textarea
            rows={8}
            aria-label={t.configs.inspectRaw}
            autoCorrect="off"
            spellCheck={false}
            disabled={restoring}
            value={restoreText}
            onChange={(e) => {
              setRestoreResult(null);
              setRestoreText(e.target.value);
              setRestoreFileName('__manual__');
            }}
            placeholder={t.configs.rawPlaceholder}
          />
        </div>
      </details>
    </Panel>
  );
}
