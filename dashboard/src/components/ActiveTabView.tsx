import type {
  BrokerMetrics, BrokerStats, ClusterLinkInfo, ClusterOverview,
  ClusterRaftInfo, MonitorCurrent, NodeStatus,
} from '../types/api';
import type { TabId } from './Shell';
import { OverviewView, type TelemetryHistory } from '../views/OverviewView';
import { ClientsView } from '../views/ClientsView';
import { RoutesView } from '../views/RoutesView';
import { PublishView } from '../views/PublishView';
import { WsClientView } from '../views/WsClientView';
import { QueuesStreamsView } from '../views/QueuesStreamsView';
import { RetainedDelayedView } from '../views/RetainedDelayedView';
import { RulesView } from '../views/RulesView';
import { PipelinesView } from '../views/PipelinesView';
import { BridgesSchemasView } from '../views/BridgesSchemasView';
import { GatewaysExhookView } from '../views/GatewaysExhookView';
import { EnterpriseClusterView } from '../views/EnterpriseClusterView';
import { EnterpriseOpsView } from '../views/EnterpriseOpsView';
import { TelemetrySsoView } from '../views/TelemetrySsoView';
import { ExtensionsHubView } from '../views/ExtensionsHubView';
import { SecurityView } from '../views/SecurityView';
import { ApiKeysView } from '../views/ApiKeysView';
import { GovernanceView } from '../views/GovernanceView';
import { TraceView } from '../views/TraceView';
import { ConfigsBackupView } from '../views/ConfigsBackupView';

export interface ActiveTabViewProps {
  activeTab: TabId;
  pollMs: number;
  refreshSeq: number;
  status: NodeStatus | null;
  stats: BrokerStats | null;
  metrics: BrokerMetrics | null;
  cluster: ClusterOverview | null;
  monitor: MonitorCurrent | null;
  raft: ClusterRaftInfo | null;
  links: ClusterLinkInfo[];
  history: TelemetryHistory;
  onRefresh: () => void;
  onRulesCountChange: (count: number) => void;
}

export function ActiveTabView({
  activeTab,
  pollMs,
  refreshSeq,
  status,
  stats,
  metrics,
  cluster,
  monitor,
  raft,
  links,
  history,
  onRefresh,
  onRulesCountChange,
}: ActiveTabViewProps) {
  switch (activeTab) {
    case 'overview':
      return (
        <OverviewView
          status={status}
          stats={stats}
          metrics={metrics}
          cluster={cluster}
          monitor={monitor}
          raft={raft}
          links={links}
          history={history}
          refreshSeq={refreshSeq}
          onRefresh={onRefresh}
        />
      );
    case 'clients':
      return <ClientsView pollMs={pollMs} refreshSeq={refreshSeq} />;
    case 'routes':
      return <RoutesView pollMs={pollMs} refreshSeq={refreshSeq} />;
    case 'publish':
      return <PublishView />;
    case 'ws-client':
      return <WsClientView />;
    case 'queues-streams':
      return <QueuesStreamsView pollMs={pollMs} refreshSeq={refreshSeq} />;
    case 'retained':
      return <RetainedDelayedView pollMs={pollMs} refreshSeq={refreshSeq} />;
    case 'rules':
      return <RulesView pollMs={pollMs} refreshSeq={refreshSeq} onCountChange={onRulesCountChange} />;
    case 'pipelines':
      return <PipelinesView pollMs={pollMs} refreshSeq={refreshSeq} />;
    case 'bridges':
      return <BridgesSchemasView pollMs={pollMs} refreshSeq={refreshSeq} />;
    case 'gateways':
      return <GatewaysExhookView pollMs={pollMs} refreshSeq={refreshSeq} />;
    case 'enterprise-cluster':
      return <EnterpriseClusterView pollMs={pollMs} refreshSeq={refreshSeq} />;
    case 'enterprise-ops':
      return <EnterpriseOpsView pollMs={pollMs} refreshSeq={refreshSeq} />;
    case 'enterprise-telemetry':
      return <TelemetrySsoView pollMs={pollMs} refreshSeq={refreshSeq} />;
    case 'extensions-hub':
      return <ExtensionsHubView pollMs={pollMs} refreshSeq={refreshSeq} />;
    case 'security':
      return <SecurityView pollMs={pollMs} refreshSeq={refreshSeq} />;
    case 'apikeys':
      return <ApiKeysView pollMs={pollMs} refreshSeq={refreshSeq} />;
    case 'governance':
      return <GovernanceView pollMs={pollMs} refreshSeq={refreshSeq} />;
    case 'trace':
      return <TraceView pollMs={pollMs} refreshSeq={refreshSeq} />;
    case 'configs':
      return <ConfigsBackupView pollMs={pollMs} refreshSeq={refreshSeq} />;
  }
}
