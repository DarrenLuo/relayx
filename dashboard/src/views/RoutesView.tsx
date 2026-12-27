import { useCallback, useEffect, useState } from 'react';
import { api, usePoll } from '../lib/api';
import { useI18n } from '../lib/i18n';
import type { Paginated, RouteInfo, SubscriptionInfo } from '../types/api';
import { CopyButton } from '../components/CopyButton';
import { EmptyState } from '../components/EmptyState';
import { Panel, SectionHead } from '../components/UiPrimitives';

interface RoutesViewProps {
  pollMs: number;
  refreshSeq: number;
}

export function RoutesView({ pollMs, refreshSeq }: RoutesViewProps) {
  const { t } = useI18n();
  const [topicFilter, setTopicFilter] = useState('');
  const [debouncedFilter, setDebouncedFilter] = useState('');
  const [subs, setSubs] = useState<SubscriptionInfo[]>([]);
  const [routes, setRoutes] = useState<RouteInfo[]>([]);

  useEffect(() => {
    const id = window.setTimeout(() => setDebouncedFilter(topicFilter), 180);
    return () => window.clearTimeout(id);
  }, [topicFilter]);

  const load = useCallback(
    async (signal?: AbortSignal) => {
      const tf = debouncedFilter.trim();
      const [subRes, routeRes] = await Promise.all([
        api<Paginated<SubscriptionInfo>>(
          `/api/v5/subscriptions${tf ? `?topic=${encodeURIComponent(tf)}` : ''}`,
          { signal },
        ),
        api<Paginated<RouteInfo>>('/api/v5/routes', { signal }),
      ]);
      setSubs(subRes.data || []);
      setRoutes(routeRes.data || []);
    },
    [debouncedFilter],
  );

  const reload = usePoll(load, pollMs, true, `${refreshSeq}:${debouncedFilter}`);

  return (
    <div>
      <SectionHead
        title={t.routes.title}
        subtitle={t.routes.subtitle}
        actions={
          <>
            <input
              type="search"
              value={topicFilter}
              onChange={(e) => setTopicFilter(e.target.value)}
              placeholder={t.routes.filterPlaceholder}
              aria-label={t.routes.filterPlaceholder}
              className="w-full sm:w-[200px] font-mono"
            />
            <button type="button" className="btn" onClick={reload}>
              {t.common.reload}
            </button>
          </>
        }
      />

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <Panel title={t.routes.subsTitle} subtitle={t.routes.subsSub}>
          {subs.length ? (
            <div className="overflow-x-auto">
              <table className="data-table">
                <thead>
                  <tr>
                    <th scope="col">{t.wsClient.clientId}</th>
                    <th scope="col">{t.wsClient.topic}</th>
                    <th scope="col">{t.wsClient.qos}</th>
                    <th scope="col">{t.clients.node}</th>
                    <th scope="col">{t.common.actions}</th>
                  </tr>
                </thead>
                <tbody>
                  {subs.map((s) => (
                    <tr key={`${s.clientid}-${s.topic}-${s.qos}`}>
                      <td className="font-mono">{s.clientid}</td>
                      <td className="font-mono">{s.topic}</td>
                      <td className="tabular-nums">{s.qos}</td>
                      <td className="font-mono">{s.node || '-'}</td>
                      <td>
                        <CopyButton value={s.topic} label={t.common.copy} toastMessage={t.clients.topicCopied} />
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : (
            <EmptyState title={t.clients.noSubs} />
          )}
        </Panel>

        <Panel title={t.routes.routesTitle} subtitle={t.routes.routesSub}>
          {routes.length ? (
            <div className="overflow-x-auto">
              <table className="data-table">
                <thead>
                  <tr>
                    <th scope="col">{t.wsClient.topicFilter}</th>
                    <th scope="col">{t.routes.ownerNode}</th>
                    <th scope="col">{t.common.actions}</th>
                  </tr>
                </thead>
                <tbody>
                  {routes.map((r) => (
                    <tr key={`${r.topic}-${r.node}`}>
                      <td className="font-mono">{r.topic}</td>
                      <td className="font-mono">{r.node}</td>
                      <td>
                        <CopyButton value={r.topic} label={t.common.copy} toastMessage={t.routes.routeCopied} />
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : (
            <EmptyState title={t.routes.noRoutes} />
          )}
        </Panel>
      </div>
    </div>
  );
}
