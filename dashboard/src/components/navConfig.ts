import type { ComponentType } from 'react';
import {
  Activity, Bell, Blocks, Code2, Cpu, FileCode2, GitBranch, Inbox,
  KeyRound, Layers, Network, Radio, Search, Send, Server, Shield,
  Sliders, Terminal, Users, Workflow,
} from 'lucide-react';
import type { LocaleDict } from '../locales/en';

export type TabId =
  | 'overview' | 'clients' | 'routes' | 'publish' | 'ws-client' | 'queues-streams' | 'retained'
  | 'rules' | 'pipelines' | 'bridges' | 'gateways'
  | 'enterprise-cluster' | 'enterprise-ops' | 'enterprise-telemetry' | 'extensions-hub'
  | 'security' | 'apikeys' | 'governance' | 'trace' | 'configs';

export type NavGroupKey = keyof LocaleDict['navGroups'];
export type NavLabelKey = keyof LocaleDict['nav'];

export interface NavItem {
  id: TabId;
  labelKey: NavLabelKey;
  groupKey: NavGroupKey;
  icon: ComponentType<{ className?: string }>;
  countKey?: 'clients' | 'subs' | 'rules' | 'alarms';
}

export const NAV_ITEMS: NavItem[] = [
  { id: 'overview', labelKey: 'overview', groupKey: 'clusterMessaging', icon: Activity },
  { id: 'clients', labelKey: 'clients', groupKey: 'clusterMessaging', icon: Users, countKey: 'clients' },
  { id: 'routes', labelKey: 'routes', groupKey: 'clusterMessaging', icon: GitBranch, countKey: 'subs' },
  { id: 'publish', labelKey: 'publish', groupKey: 'clusterMessaging', icon: Send },
  { id: 'ws-client', labelKey: 'wsClient', groupKey: 'clusterMessaging', icon: Terminal },
  { id: 'queues-streams', labelKey: 'queuesStreams', groupKey: 'clusterMessaging', icon: Inbox },
  { id: 'retained', labelKey: 'retained', groupKey: 'clusterMessaging', icon: Layers },
  { id: 'rules', labelKey: 'rules', groupKey: 'dataExtensions', icon: Code2, countKey: 'rules' },
  { id: 'pipelines', labelKey: 'pipelines', groupKey: 'dataExtensions', icon: Workflow },
  { id: 'bridges', labelKey: 'bridges', groupKey: 'dataExtensions', icon: Network },
  { id: 'gateways', labelKey: 'gateways', groupKey: 'dataExtensions', icon: Radio },
  { id: 'enterprise-cluster', labelKey: 'enterpriseCluster', groupKey: 'enterprise', icon: Server },
  { id: 'enterprise-ops', labelKey: 'enterpriseOps', groupKey: 'enterprise', icon: Cpu },
  { id: 'enterprise-telemetry', labelKey: 'enterpriseTelemetry', groupKey: 'enterprise', icon: FileCode2 },
  { id: 'extensions-hub', labelKey: 'extensionsHub', groupKey: 'enterprise', icon: Blocks },
  { id: 'security', labelKey: 'security', groupKey: 'securityOps', icon: Shield },
  { id: 'apikeys', labelKey: 'apikeys', groupKey: 'securityOps', icon: KeyRound },
  { id: 'governance', labelKey: 'governance', groupKey: 'securityOps', icon: Bell, countKey: 'alarms' },
  { id: 'trace', labelKey: 'trace', groupKey: 'securityOps', icon: Search },
  { id: 'configs', labelKey: 'configs', groupKey: 'securityOps', icon: Sliders },
];

export const NAV_GROUPS: NavGroupKey[] = ['clusterMessaging', 'dataExtensions', 'enterprise', 'securityOps'];

export interface TopbarMeta {
  node: string;
  role: string;
  ready: boolean;
  readyLabel: string;
  version: string;
  uptimeSecs: number;
  counts: { clients: number; subs: number; rules: number; alarms: number };
}
