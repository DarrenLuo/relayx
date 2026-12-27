import { useCallback, useState } from 'react';
import { api, usePoll } from '../lib/api';
import { encPath, fmtNum } from '../lib/format';
import { useI18n } from '../lib/i18n';
import type { ExHookServer, GatewayClientInfo, GatewayInfo, Paginated } from '../types/api';
import { Drawer } from '../components/Drawer';
import { EmptyState } from '../components/EmptyState';
import { useToast } from '../components/Toast';
import { Panel, SectionHead, StatusTag } from '../components/UiPrimitives';
import { ExhookPanel } from './gateways/ExhookPanel';

interface GatewaysExhookViewProps {
  pollMs: number;
  refreshSeq: number;
}

export function GatewaysExhookView({ pollMs, refreshSeq }: GatewaysExhookViewProps) {
  const { t } = useI18n();
  const [gateways, setGateways] = useState<GatewayInfo[]>([]);
  const [exhooks, setExhooks] = useState<ExHookServer[]>([]);
  const [gwDrawer, setGwDrawer] = useState<{ gw: GatewayInfo; clients: GatewayClientInfo[] } | null>(null);
  const notify = useToast();

  const load = useCallback(async (signal?: AbortSignal) => {
    const [gwRes, exRes] = await Promise.all([
      api<Paginated<GatewayInfo>>('/api/v5/gateways', { signal }),
      api<Paginated<ExHookServer>>('/api/v5/exhook', { signal }),
    ]);
    setGateways(gwRes.data || []);
    setExhooks(exRes.data || []);
  }, []);

  const reload = usePoll(load, pollMs, true, refreshSeq);

  const toggleGateway = async (g: GatewayInfo) => {
    try {
      await api(`/api/v5/gateways/${encPath(g.name)}/${g.enable ? 'disable' : 'enable'}`, {
        method: 'POST',
        body: '{}',
      });
      notify((g.enable ? t.gateways.gwStopped : t.gateways.gwStarted).replace('{name}', g.name));
      reload();
    } catch (err) {
      notify(err instanceof Error ? err.message : t.gateways.gwToggleFailed, 'error');
    }
  };

  const inspectGatewayClients = async (g: GatewayInfo) => {
    try {
      const res = await api<Paginated<GatewayClientInfo>>(`/api/v5/gateways/${encPath(g.name)}/clients`);
      setGwDrawer({ gw: g, clients: res.data || [] });
    } catch (err) {
      notify(err instanceof Error ? err.message : t.gateways.loadClientsFailed, 'error');
    }
  };

  const gwStatusLabel = (status: string) => {
    if (status === 'running') return t.common.running;
    if (status === 'stopped') return t.common.stopped;
    if (status === 'unloaded') return t.gateways.unloaded;
    return status;
  };

  return (
    <div className="flex flex-col gap-5">
      <SectionHead
        title={t.gateways.title}
        subtitle={t.gateways.subtitle}
        actions={
          <button type="button" className="btn" onClick={reload}>
            {t.common.refresh}
          </button>
        }
      />

      <Panel title={t.gateways.gwTitle} subtitle={t.gateways.gwSub}>
        {gateways.length ? (
          <div className="overflow-x-auto">
            <table className="data-table">
              <thead>
                <tr>
                  <th scope="col">{t.gateways.colProtocol}</th>
                  <th scope="col">{t.gateways.colListen}</th>
                  <th scope="col">{t.common.status}</th>
                  <th scope="col">{t.gateways.colConnections}</th>
                  <th scope="col">{t.gateways.colMessages}</th>
                  <th scope="col">{t.common.actions}</th>
                </tr>
              </thead>
              <tbody>
                {gateways.map((g) => {
                  const unloaded = g.status === 'unloaded';
                  return (
                    <tr key={g.name}>
                      <td>
                        <div className="font-semibold text-ink-1">{g.protocol}</div>
                        <div className="t-sm font-mono text-ink-2">{g.name}</div>
                      </td>
                      <td className="font-mono">{g.listen_addr}</td>
                      <td>
                        <StatusTag
                          label={gwStatusLabel(g.status)}
                          tone={g.status === 'running' ? 'ok' : unloaded ? 'neutral' : 'warn'}
                        />
                      </td>
                      <td className="tabular-nums">{fmtNum(g.current_connections)}</td>
                      <td className="tabular-nums">
                        {fmtNum(g.messages_in)} / {fmtNum(g.messages_out)}
                      </td>
                      <td>
                        <div className="inline-flex gap-1.5">
                          <button
                            type="button"
                            disabled={unloaded}
                            className={g.enable ? 'btn btn-danger' : 'btn'}
                            onClick={() => toggleGateway(g)}
                          >
                            {unloaded ? t.gateways.unloaded : g.enable ? t.common.stop : t.common.start}
                          </button>
                          <button type="button" className="btn btn-subtle" onClick={() => inspectGatewayClients(g)}>
                            {t.gateways.clientsBtn}
                          </button>
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        ) : (
          <EmptyState title={t.gateways.noGateways} />
        )}
      </Panel>

      <ExhookPanel exhooks={exhooks} onChanged={reload} />

      <Drawer
        open={gwDrawer !== null}
        title={gwDrawer?.gw.protocol || t.gateways.clientsDrawerTitle}
        subtitle={
          gwDrawer
            ? t.gateways.clientsDrawerSub
                .replace('{addr}', gwDrawer.gw.listen_addr)
                .replace('{n}', String(gwDrawer.clients.length))
            : ''
        }
        onClose={() => setGwDrawer(null)}
      >
        {gwDrawer?.clients.length ? (
          <div className="overflow-x-auto">
            <table className="data-table">
              <thead>
                <tr>
                  <th scope="col">{t.gateways.colClientId}</th>
                  <th scope="col">{t.gateways.colPeer}</th>
                  <th scope="col">{t.gateways.colProtocol}</th>
                  <th scope="col">{t.common.connected}</th>
                </tr>
              </thead>
              <tbody>
                {gwDrawer.clients.map((c, idx) => (
                  <tr key={c.clientid || c.id || idx}>
                    <td className="font-mono">{c.clientid || c.id || '-'}</td>
                    <td className="font-mono">{c.peername || c.ip_address || '-'}</td>
                    <td>{c.protocol || gwDrawer.gw.name}</td>
                    <td>{(c.connected ?? true) ? t.common.yes : t.common.no}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <EmptyState title={t.gateways.noClients} />
        )}
      </Drawer>
    </div>
  );
}
