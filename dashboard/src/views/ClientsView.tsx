import { useEffect, useRef, useState } from 'react';
import { api } from '../lib/api';
import { usePagedList } from '../lib/usePagedList';
import { encPath } from '../lib/format';
import { useI18n } from '../lib/i18n';
import type { ClientInfo, Paginated, SubscriptionInfo } from '../types/api';
import { useConfirm } from '../components/ConfirmDialog';
import { CopyButton } from '../components/CopyButton';
import { Drawer } from '../components/Drawer';
import { EmptyState } from '../components/EmptyState';
import { PaginationBar } from '../components/PaginationBar';
import { useToast } from '../components/Toast';
import { KvGrid, Panel, SectionHead } from '../components/UiPrimitives';

interface ClientsViewProps {
  pollMs: number;
  refreshSeq: number;
}

export function ClientsView({ pollMs, refreshSeq }: ClientsViewProps) {
  const { t } = useI18n();
  const [search, setSearch] = useState('');
  const [debouncedSearch, setDebouncedSearch] = useState('');
  const { data: clients, meta, setPage, reload: triggerReload } = usePagedList<ClientInfo>(
    '/api/v5/clients', pollMs, refreshSeq,
    debouncedSearch ? `&like_clientid=${encodeURIComponent(debouncedSearch)}` : '',
  );
  const [inspected, setInspected] = useState<ClientInfo | null>(null);
  const [inspectedSubs, setInspectedSubs] = useState<SubscriptionInfo[]>([]);
  const [drawerOpen, setDrawerOpen] = useState(false);
  const confirm = useConfirm();
  const notify = useToast();
  const inspector = useRef<AbortController | null>(null);
  const kick = useRef<AbortController | null>(null);

  useEffect(() => () => {
    inspector.current?.abort();
    kick.current?.abort();
  }, []);

  useEffect(() => {
    if (debouncedSearch === search.trim()) return;
    const id = window.setTimeout(() => {
      setDebouncedSearch(search.trim());
      setPage(1);
    }, 180);
    return () => window.clearTimeout(id);
  }, [search, debouncedSearch, setPage]);

  const openInspector = async (client: ClientInfo) => {
    inspector.current?.abort();
    const ctrl = new AbortController();
    inspector.current = ctrl;
    setInspected(client);
    setInspectedSubs([]);
    setDrawerOpen(true);
    try {
      const [detail, subs] = await Promise.all([
        api<ClientInfo>(`/api/v5/clients/${encPath(client.clientid)}`, { signal: ctrl.signal }),
        api<Paginated<SubscriptionInfo>>(`/api/v5/clients/${encPath(client.clientid)}/subscriptions`, { signal: ctrl.signal }),
      ]);
      if (ctrl.signal.aborted) return;
      setInspected(detail);
      setInspectedSubs(subs.data || []);
    } catch (err) {
      if (!ctrl.signal.aborted) notify(err instanceof Error ? err.message : t.clients.inspectFailed, 'error');
    }
  };

  const kickClient = async (clientId: string) => {
    kick.current?.abort();
    const ctrl = new AbortController();
    kick.current = ctrl;
    const ok = await confirm({
      title: t.clients.kickTitle,
      message: t.clients.kickMsg.replace('{id}', clientId),
      confirmLabel: t.clients.kickBtn,
      danger: true,
    });
    if (!ok || ctrl.signal.aborted) return;
    const kickedInspector = inspected?.clientid === clientId ? inspector.current : null;
    kickedInspector?.abort();
    try {
      await api(`/api/v5/clients/${encPath(clientId)}`, { method: 'DELETE', signal: ctrl.signal });
      if (ctrl.signal.aborted) return;
      notify(t.clients.kicked.replace('{id}', clientId));
      if (kickedInspector && inspector.current === kickedInspector) setDrawerOpen(false);
      triggerReload();
    } catch (err) {
      if (!ctrl.signal.aborted) notify(err instanceof Error ? err.message : t.clients.kickFailed, 'error');
    }
  };

  return (
    <div>
      <SectionHead
        title={t.clients.title}
        subtitle={t.clients.subtitle}
        actions={
          <>
            <input
              type="search"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder={t.clients.filterPlaceholder}
              aria-label={t.clients.filterPlaceholder}
              className="w-full sm:w-[220px]"
            />
            <button type="button" className="btn" onClick={triggerReload}>
              {t.common.reload}
            </button>
          </>
        }
      />

      <Panel>
        {clients.length ? (
          <div className="overflow-x-auto">
            <table className="data-table">
              <thead>
                <tr>
                  <th scope="col">{t.wsClient.clientId}</th>
                  <th scope="col">{t.wsClient.username}</th>
                  <th scope="col">{t.clients.ipAddress}</th>
                  <th scope="col">{t.wsClient.protocol}</th>
                  <th scope="col">{t.clients.transport}</th>
                  <th scope="col">{t.clients.keepalive}</th>
                  <th scope="col">{t.clients.node}</th>
                  <th scope="col">{t.common.actions}</th>
                </tr>
              </thead>
              <tbody>
                {clients.map((c) => (
                  <tr key={c.clientid}>
                    <td>
                      <button
                        type="button"
                        className="font-mono font-semibold text-ink-1 hover:text-accent cursor-pointer text-left"
                        onClick={() => openInspector(c)}
                      >
                        {c.clientid}
                      </button>
                    </td>
                    <td>{c.username || '-'}</td>
                    <td className="font-mono">{c.ip_address || '-'}</td>
                    <td className="tabular-nums">MQTT v{c.proto_ver ?? 5}</td>
                    <td>{c.transport || 'tcp'}</td>
                    <td className="tabular-nums">{c.keepalive ?? 0}s</td>
                    <td className="font-mono">{c.node || '-'}</td>
                    <td>
                      <div className="inline-flex gap-1.5">
                        <button type="button" className="btn" onClick={() => openInspector(c)}>
                          {t.clients.inspect}
                        </button>
                        <button type="button" className="btn btn-danger" onClick={() => kickClient(c.clientid)}>
                          {t.clients.kick}
                        </button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <EmptyState
            title={t.clients.emptyTitle}
            description={search ? t.clients.emptyFiltered : t.clients.emptyDesc}
          />
        )}
        {meta && <PaginationBar {...meta} label={t.clients.title} onPageChange={setPage} />}
      </Panel>

      <Drawer
        open={drawerOpen}
        title={inspected?.clientid || t.clients.sessionTitle}
        subtitle={inspected ? `${t.clients.node} ${inspected.node || '-'} | MQTT v${inspected.proto_ver ?? 5}` : ''}
        onClose={() => {
          inspector.current?.abort();
          setDrawerOpen(false);
        }}
      >
        {inspected ? (
          <div className="flex flex-col gap-5">
            <KvGrid
              items={[
                { label: t.wsClient.username, value: inspected.username || '-', mono: true },
                { label: t.clients.ipAddress, value: inspected.ip_address || '-', mono: true },
                { label: t.clients.transport, value: inspected.transport || 'tcp' },
                { label: t.clients.keepalive, value: `${inspected.keepalive ?? 0}s`, numeric: true },
                { label: t.wsClient.cleanStart, value: (inspected.clean_start ?? true) ? t.common.yes : t.common.no },
                { label: t.common.connected, value: (inspected.connected ?? true) ? t.common.yes : t.common.no },
              ]}
            />
            <div>
              <h3 className="t-heading font-semibold mb-2">
                {t.clients.subsHeading} ({inspectedSubs.length})
              </h3>
              <div className="overflow-x-auto">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th scope="col">{t.wsClient.topicFilter}</th>
                      <th scope="col">{t.wsClient.qos}</th>
                      <th scope="col">{t.common.actions}</th>
                    </tr>
                  </thead>
                  <tbody>
                    {inspectedSubs.length ? (
                      inspectedSubs.map((s) => (
                        <tr key={`${s.topic}-${s.qos}`}>
                          <td className="font-mono">{s.topic}</td>
                          <td className="tabular-nums">QoS {s.qos}</td>
                          <td>
                            <CopyButton value={s.topic} label={t.common.copy} toastMessage={t.clients.topicCopied} />
                          </td>
                        </tr>
                      ))
                    ) : (
                      <tr>
                        <td colSpan={3} className="text-ink-2 py-4">{t.clients.noSubs}</td>
                      </tr>
                    )}
                  </tbody>
                </table>
              </div>
            </div>
            <div className="flex items-center gap-2 pt-2 border-t border-line">
              <CopyButton value={inspected.clientid} label={t.clients.copyClientId} toastMessage={t.clients.clientIdCopied} />
              <button type="button" className="btn btn-danger" onClick={() => kickClient(inspected.clientid)}>
                {t.clients.kickBtn}
              </button>
            </div>
          </div>
        ) : null}
      </Drawer>
    </div>
  );
}
