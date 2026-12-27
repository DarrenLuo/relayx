import { useState } from 'react';
import { api } from '../lib/api';
import { fmtBytes, fmtDuration, fmtNum, fmtRate } from '../lib/format';
import { useI18n } from '../lib/i18n';
import type {
  BrokerMetrics, BrokerStats, ClusterLinkInfo, ClusterOverview,
  ClusterRaftInfo, MonitorCurrent, NodeStatus,
} from '../types/api';
import { OverviewChartsRow } from '../components/OverviewChartsRow';
import { TopologyGraph } from '../components/TopologyGraph';
import { useConfirm } from '../components/ConfirmDialog';
import { useToast } from '../components/Toast';
import { KvGrid, Panel, SectionHead, StatusTag } from '../components/UiPrimitives';

export interface TelemetryHistory {
  ts: number[];
  inRate: number[];
  outRate: number[];
  conns: number[];
}

interface OverviewViewProps {
  status: NodeStatus | null;
  stats: BrokerStats | null;
  metrics: BrokerMetrics | null;
  cluster: ClusterOverview | null;
  monitor: MonitorCurrent | null;
  raft: ClusterRaftInfo | null;
  links: ClusterLinkInfo[];
  history: TelemetryHistory;
  refreshSeq: number;
  onRefresh: () => void;
}

export function OverviewView({
  status,
  stats,
  metrics,
  cluster,
  monitor,
  raft,
  links,
  history,
  refreshSeq,
  onRefresh,
}: OverviewViewProps) {
  const { t } = useI18n();
  const [joinAddr, setJoinAddr] = useState('');
  const confirm = useConfirm();
  const notify = useToast();

  const inRate = history.inRate[history.inRate.length - 1] ?? 0;
  const outRate = history.outRate[history.outRate.length - 1] ?? 0;

  const onJoin = async () => {
    const addr = joinAddr.trim();
    if (!addr) {
      notify('Enter peer cluster address (e.g. core2:5369)', 'error');
      return;
    }
    try {
      await api('/api/v5/cluster/join', { method: 'POST', body: JSON.stringify({ addr }) });
      setJoinAddr('');
      notify(`Joined cluster peer ${addr}`);
      onRefresh();
    } catch (err) {
      notify(err instanceof Error ? err.message : 'Join failed', 'error');
    }
  };

  const onLeave = async () => {
    const ok = await confirm({
      title: t.overview.leaveTitle,
      message: t.overview.leaveMsg,
      confirmLabel: t.overview.leaveConfirm,
      danger: true,
    });
    if (!ok) return;
    try {
      await api('/api/v5/cluster/leave', { method: 'POST', body: '{}' });
      notify('Node left the cluster');
      onRefresh();
    } catch (err) {
      notify(err instanceof Error ? err.message : 'Leave failed', 'error');
    }
  };

  const r = raft?.raft;
  const votersCount = Array.isArray(r?.voters) ? r.voters.length : (raft?.core_nodes?.length ?? 0);
  const tr = raft?.transport || {};
  const fwdEnq = (tr.qos0_enqueued ?? 0) + (tr.qos12_enqueued ?? 0);
  const fwdDrop = (tr.qos0_dropped ?? 0) + (tr.qos12_overflow_dropped ?? 0);
  const caps = raft?.capabilities || cluster?.capabilities;
  const protoVer =
    status?.protocol_version ??
    raft?.protocol_version ??
    cluster?.protocol_version ??
    caps?.active_protocol_version;
  const capCount = caps?.active_capability_names?.length ?? caps?.local_capability_names?.length;
  const bpapiValue = protoVer !== undefined
    ? `v${protoVer}${capCount !== undefined ? ` (${capCount} ${t.overview.capabilitiesLabel})` : ''}${caps?.mixed_version_rolling_upgrade ? ` | ${t.overview.bpapiRolling}` : ''}`
    : '-';

  const nodes = cluster?.nodes || [];
  const raftSummary = cluster?.raft
    ? `, Raft ${cluster.raft.role} (term ${cluster.raft.term ?? cluster.raft.current_term ?? 0})`
    : '';
  const clusterSummary = cluster
    ? `${cluster.name}: ${cluster.core_nodes?.length ?? 0} ${t.overview.core}, ${cluster.replicant_nodes?.length ?? 0} ${t.overview.replicant}, ${cluster.connected_peers ?? 0} peers, ${links.length} WAN${raftSummary}`
    : t.overview.topologyDefaultSub;

  return (
    <div className="flex flex-col gap-5">
      <SectionHead
        title={t.overview.title}
        subtitle={
          status
            ? `${t.overview.nodeInCluster} ${status.node} (${status.role}) | ${cluster?.name || t.overview.localCluster}`
            : t.overview.loading
        }
        actions={
          <>
            <input
              value={joinAddr}
              onChange={(e) => setJoinAddr(e.target.value)}
              placeholder={t.overview.peerPlaceholder}
              aria-label={t.overview.peerAria}
              className="w-full sm:w-[180px] font-mono"
            />
            <button type="button" className="btn btn-primary" onClick={onJoin}>
              {t.overview.joinCluster}
            </button>
            <button type="button" className="btn btn-danger" onClick={onLeave}>
              {t.overview.leave}
            </button>
          </>
        }
      />

      <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 bg-surface border border-line rounded-lg divide-y sm:divide-y-0 sm:divide-x divide-line">
        <div className="px-5 py-4 min-w-0">
          <div className="t-sm text-ink-2 font-medium">{t.overview.activeConnections}</div>
          <div className="t-display font-bold text-ink-1 tabular-nums my-1">
            {fmtNum(stats?.['connections.count'])}
          </div>
          <div className="flex flex-wrap gap-3 t-sm text-ink-2 tabular-nums">
            <span>{t.overview.peak} {fmtNum(stats?.['connections.max'])}</span>
            <span>{t.overview.sessions} {fmtNum(stats?.['sessions.count'])}</span>
          </div>
        </div>

        <div className="px-5 py-4 min-w-0">
          <div className="t-sm text-ink-2 font-medium">{t.overview.subscriptions}</div>
          <div className="t-display font-bold text-ink-1 tabular-nums my-1">
            {fmtNum(stats?.['subscriptions.count'])}
          </div>
          <div className="flex flex-wrap gap-3 t-sm text-ink-2 tabular-nums">
            <span>{t.overview.retained} {fmtNum(stats?.['retained.count'])}</span>
            <span>{t.overview.delayed} {fmtNum(stats?.['delayed.count'])}</span>
          </div>
        </div>

        <div className="px-5 py-4 min-w-0">
          <div className="t-sm text-ink-2 font-medium">{t.overview.messagesInbound}</div>
          <div className="t-display font-bold text-ink-1 tabular-nums my-1">
            {fmtNum(metrics?.['messages.received'])}
          </div>
          <div className="flex flex-wrap gap-3 t-sm text-ink-2 tabular-nums">
            <span className="text-accent font-semibold">{fmtRate(inRate, ' msg/s')}</span>
            <span>{t.overview.dropped} {fmtNum(metrics?.['messages.dropped'])}</span>
          </div>
        </div>

        <div className="px-5 py-4 min-w-0">
          <div className="t-sm text-ink-2 font-medium">{t.overview.messagesOutbound}</div>
          <div className="t-display font-bold text-ink-1 tabular-nums my-1">
            {fmtNum(metrics?.['messages.sent'])}
          </div>
          <div className="flex flex-wrap gap-3 t-sm text-ink-2 tabular-nums">
            <span className="text-series-2 font-semibold">{fmtRate(outRate, ' msg/s')}</span>
            <span>{t.overview.authOk} {fmtNum(metrics?.['client.auth.success'])}</span>
          </div>
        </div>
      </div>

      <OverviewChartsRow liveHistory={history} refreshSeq={refreshSeq} />

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <Panel
          title={t.overview.monitorTitle}
          subtitle={t.overview.monitorSub}
          actions={
            <StatusTag
              label={monitor?.overloaded ? t.overview.overloaded : t.overview.healthy}
              tone={monitor?.overloaded ? 'danger' : 'ok'}
            />
          }
        >
          <KvGrid
            items={[
              { label: t.overview.ingressRate, value: fmtRate(monitor?.received_msg_rate ?? inRate, ' msg/s'), numeric: true },
              { label: t.overview.egressRate, value: fmtRate(monitor?.sent_msg_rate ?? outRate, ' msg/s'), numeric: true },
              { label: t.overview.droppedRate, value: fmtRate(monitor?.dropped_msg_rate ?? 0, ' msg/s'), numeric: true },
              { label: t.overview.bytesInbound, value: fmtBytes(monitor?.bytes_received_rate ?? 0, '/s'), numeric: true },
              { label: t.overview.bytesOutbound, value: fmtBytes(monitor?.bytes_sent_rate ?? 0, '/s'), numeric: true },
              {
                label: t.overview.routesAlarms,
                value: `${fmtNum(monitor?.topics ?? 0)} / ${fmtNum(monitor?.alarms_active ?? 0)}`,
                numeric: true,
              },
            ]}
          />
        </Panel>

        <Panel
          title={t.overview.raftTitle}
          subtitle={t.overview.raftSub}
          actions={
            <StatusTag
              label={r?.role || raft?.role || 'standalone'}
              tone={raft?.is_leader ? 'ok' : 'neutral'}
            />
          }
        >
          <KvGrid
            cols={2}
            items={[
              { label: t.overview.raftLeader, value: r?.leader_id || (raft?.is_leader ? raft.node : '-'), mono: true },
              {
                label: t.overview.termCommit,
                value: r ? `${r.term ?? r.current_term ?? 0} / ${r.commit_index ?? 0}` : '0 / 0',
                numeric: true,
              },
              {
                label: t.overview.votersDiscovery,
                value: `${votersCount} / ${raft?.discovery_strategy || 'static'}`,
                numeric: true,
              },
              { label: t.overview.bpapiProtocol, value: bpapiValue, mono: true },
              {
                label: `${t.overview.fwdEnqueued} / ${t.overview.dropped}`,
                value: `${fmtNum(fwdEnq)} / ${fmtNum(fwdDrop)}`,
                numeric: true,
              },
              {
                label: t.overview.evictionTransport,
                value: `${raft?.eviction?.evicting ? t.overview.evicting : t.overview.idle} / ${raft?.tls_enabled ? 'mTLS' : t.overview.plain}`,
              },
            ]}
          />
        </Panel>
      </div>

      <Panel title={t.overview.topologyTitle} subtitle={clusterSummary}>
        <TopologyGraph cluster={cluster} links={links} raft={raft} />
        <div className="overflow-x-auto">
          <table className="data-table">
            <thead>
              <tr>
                <th scope="col">{t.overview.colNode}</th>
                <th scope="col">{t.overview.colRole}</th>
                <th scope="col">{t.overview.colMqttAddr}</th>
                <th scope="col">{t.overview.colClusterAddr}</th>
                <th scope="col">{t.overview.colConnections}</th>
                <th scope="col">{t.overview.colSubscriptions}</th>
                <th scope="col">{t.overview.colUptime}</th>
              </tr>
            </thead>
            <tbody>
              {nodes.length ? (
                nodes.map((n) => (
                  <tr key={n.node}>
                    <td className="font-mono font-semibold">{n.node}</td>
                    <td>
                      <StatusTag
                        label={n.role}
                        tone={n.role.toLowerCase() === 'core' ? 'ok' : 'neutral'}
                      />
                    </td>
                    <td className="font-mono">{n.mqtt_addr || '-'}</td>
                    <td className="font-mono">{n.cluster_addr || '-'}</td>
                    <td className="tabular-nums">{fmtNum(n.connections)}</td>
                    <td className="tabular-nums">{fmtNum(n.subscriptions)}</td>
                    <td className="tabular-nums">{fmtDuration(n.uptime)}</td>
                  </tr>
                ))
              ) : (
                <tr>
                  <td colSpan={7} className="text-ink-2 py-5">{t.overview.noNodes}</td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </Panel>
    </div>
  );
}
