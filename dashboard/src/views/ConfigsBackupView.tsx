import { useCallback, useState } from 'react';
import { api, usePoll } from '../lib/api';
import { useI18n } from '../lib/i18n';
import type { ListenerInfo, Paginated } from '../types/api';
import { BackupRestorePanel } from '../components/BackupRestorePanel';
import { ListenersPanel } from '../components/ListenersPanel';
import { RuntimeConfigEditor } from '../components/RuntimeConfigEditor';
import { useToast } from '../components/Toast';
import { SectionHead } from '../components/UiPrimitives';

interface ConfigsBackupViewProps {
  pollMs: number;
  refreshSeq: number;
}

export function ConfigsBackupView({ pollMs, refreshSeq }: ConfigsBackupViewProps) {
  const { t } = useI18n();
  const [listeners, setListeners] = useState<ListenerInfo[]>([]);
  const [serverConfig, setServerConfig] = useState<Record<string, unknown> | null>(null);
  const notify = useToast();

  const load = useCallback(async (signal?: AbortSignal) => {
    const [lRes, cfgRes] = await Promise.all([
      api<Paginated<ListenerInfo>>('/api/v5/listeners', { signal }),
      api<Record<string, unknown>>('/api/v5/configs', { signal }),
    ]);
    setListeners(lRes.data || []);
    setServerConfig(cfgRes);
  }, []);

  const reload = usePoll(load, pollMs, true, refreshSeq);

  const reloadTls = async () => {
    try {
      const res = await api<{ generation?: number }>('/api/v5/listeners/tls/reload', {
        method: 'POST',
        body: '{}',
      });
      notify(t.configs.tlsReloaded.replace('{gen}', String(res.generation ?? 1)));
    } catch (err) {
      notify(err instanceof Error ? err.message : t.configs.tlsReloadFail, 'error');
    }
  };

  return (
    <div className="flex flex-col gap-5">
      <SectionHead
        title={t.configs.title}
        subtitle={t.configs.subtitle}
        actions={
          <button type="button" className="btn btn-primary" onClick={reloadTls}>
            {t.configs.reloadTls}
          </button>
        }
      />

      <ListenersPanel listeners={listeners} onChanged={reload} />

      <RuntimeConfigEditor
        serverConfig={serverConfig}
        onReload={reload}
        onUpdated={(next) => setServerConfig(next)}
      />

      <BackupRestorePanel />
    </div>
  );
}
