import { useState } from 'react';
import type { ClusterLinkInfo, ClusterNodeInfo, ClusterOverview, ClusterRaftInfo } from '../types/api';
import { fmtDuration, fmtNum } from '../lib/format';
import { useI18n } from '../lib/i18n';

type Selection =
  | { kind: 'node'; data: ClusterNodeInfo }
  | { kind: 'link'; data: ClusterLinkInfo };

interface TopologyGraphProps {
  cluster: ClusterOverview | null;
  links: ClusterLinkInfo[];
  raft: ClusterRaftInfo | null;
}

function clip(str: string, max: number): string {
  return str.length > max ? `${str.slice(0, max - 1)}...` : str;
}

export function TopologyGraph({ cluster, links, raft }: TopologyGraphProps) {
  const { t } = useI18n();
  const [selected, setSelected] = useState<Selection | null>(null);
  const nodes = cluster?.nodes || [];
  const cores = nodes.filter((n) => n.role.toLowerCase() === 'core');
  const reps = nodes.filter((n) => n.role.toLowerCase() !== 'core');
  const leaderId = raft?.raft?.leader_id || (raft?.is_leader ? raft.node : null);

  if (!nodes.length) {
    return <p className="t-sm text-ink-2 py-4">{t.overview.topologyWaiting}</p>;
  }

  const W = 900;
  const H = 224;
  const hasLinks = links.length > 0;
  const mainW = hasLinks ? 680 : W;

  const corePos = cores.map((item, i) => ({
    item,
    x: ((i + 1) / (cores.length + 1)) * mainW,
    y: reps.length ? 64 : 112,
  }));
  const repPos = reps.map((item, i) => ({
    item,
    x: ((i + 1) / (reps.length + 1)) * mainW,
    y: 164,
  }));
  const linkPos = links.slice(0, 4).map((item, i) => ({
    item,
    x: 795,
    y: ((i + 1) / (Math.min(4, links.length) + 1)) * H,
  }));
  const anchorCore = corePos[corePos.length - 1] || repPos[0];

  return (
    <div className="mb-4">
      <div className="border border-line rounded-md bg-subtle p-2.5 overflow-x-auto">
        <svg
          viewBox={`0 0 ${W} ${H}`}
          className="w-full min-w-[520px] h-[224px] block"
          role="img"
          aria-label={`Cluster topology: ${cores.length} core nodes, ${reps.length} replicant nodes, ${links.length} WAN links`}
        >
          {corePos.map((a, i) =>
            corePos.slice(i + 1).map((b) => (
              <line
                key={`${a.item.node}-${b.item.node}`}
                x1={a.x}
                y1={a.y}
                x2={b.x}
                y2={b.y}
                stroke="var(--accent)"
                strokeWidth={1.5}
                strokeOpacity={0.55}
              />
            )),
          )}
          {repPos.map((r) =>
            corePos.map((c) => (
              <line
                key={`${r.item.node}-${c.item.node}`}
                x1={r.x}
                y1={r.y - 24}
                x2={c.x}
                y2={c.y + 24}
                stroke="var(--series-2)"
                strokeWidth={1.2}
                strokeDasharray="4 3"
                strokeOpacity={0.55}
              />
            )),
          )}
          {anchorCore
            ? linkPos.map((lk) => (
                <line
                  key={`wan-${lk.item.name}`}
                  x1={anchorCore.x + 108}
                  y1={anchorCore.y}
                  x2={lk.x - 78}
                  y2={lk.y}
                  stroke={lk.item.connected ? 'var(--ok)' : 'var(--warn)'}
                  strokeWidth={1.5}
                  strokeDasharray={lk.item.connected ? undefined : '5 4'}
                />
              ))
            : null}

          {[...corePos.map((p) => ({ ...p, isCore: true })), ...repPos.map((p) => ({ ...p, isCore: false }))].map(
            ({ item, x, y, isCore }) => {
              const isLeader = Boolean(leaderId && item.node === leaderId);
              const stroke = isCore ? 'var(--accent)' : 'var(--series-2)';
              const w = 216;
              const h = 50;
              return (
                <g
                  key={item.node}
                  transform={`translate(${(x - w / 2).toFixed(1)}, ${(y - h / 2).toFixed(1)})`}
                  className="cursor-pointer"
                  tabIndex={0}
                  role="button"
                  aria-label={`Inspect node ${item.node}`}
                  onClick={() => setSelected({ kind: 'node', data: item })}
                  onKeyDown={(e) => {
                    if (e.key === 'Enter' || e.key === ' ') {
                      e.preventDefault();
                      setSelected({ kind: 'node', data: item });
                    }
                  }}
                >
                  <rect width={w} height={h} rx={6} fill="var(--bg-surface)" stroke={stroke} strokeWidth={isLeader ? 2 : 1.2} />
                  <rect width={4} height={h} rx={2} fill={stroke} />
                  <text x={14} y={20} fill="var(--ink-1)" fontSize={13} fontWeight={650} className="font-mono">
                    {clip(item.node, 24)}
                  </text>
                  <text x={14} y={39} fill="var(--ink-2)" fontSize={13} className="tabular-nums">
                    {isCore ? (isLeader ? t.overview.coreLeader : t.overview.core) : t.overview.replicant} ({item.connections ?? 0})
                  </text>
                </g>
              );
            },
          )}

          {linkPos.map(({ item, x, y }) => {
            const w = 156;
            const h = 44;
            return (
              <g
                key={item.name}
                transform={`translate(${(x - w / 2).toFixed(1)}, ${(y - h / 2).toFixed(1)})`}
                className="cursor-pointer"
                tabIndex={0}
                role="button"
                aria-label={`Inspect WAN link ${item.name}`}
                onClick={() => setSelected({ kind: 'link', data: item })}
                onKeyDown={(e) => {
                  if (e.key === 'Enter' || e.key === ' ') {
                    e.preventDefault();
                    setSelected({ kind: 'link', data: item });
                  }
                }}
              >
                <rect
                  width={w}
                  height={h}
                  rx={6}
                  fill="var(--bg-surface)"
                  stroke={item.connected ? 'var(--ok)' : 'var(--warn)'}
                  strokeWidth={1.2}
                />
                <text x={10} y={18} fill="var(--ink-1)" fontSize={13} fontWeight={600} className="font-mono">
                  {clip(`WAN ${item.name}`, 15)}
                </text>
                <text x={10} y={36} fill="var(--ink-2)" fontSize={13} className="tabular-nums">
                  {item.connected ? t.overview.wanUp : t.overview.wanRetry} | buf {item.buffered ?? 0}
                </text>
              </g>
            );
          })}
        </svg>
      </div>

      {selected ? (
        <div className="flex flex-wrap gap-x-5 gap-y-1.5 pt-2.5 mt-2.5 border-t border-line t-sm text-ink-2">
          {selected.kind === 'node' ? (
            <>
              <span>{t.overview.selectedNode}: <strong className="font-mono text-ink-1">{selected.data.node}</strong></span>
              <span>{t.overview.colRole}: <strong className="text-ink-1">{selected.data.role}</strong></span>
              <span>MQTT: <strong className="font-mono text-ink-1">{selected.data.mqtt_addr || '-'}</strong></span>
              <span>{t.overview.colClusterAddr}: <strong className="font-mono text-ink-1">{selected.data.cluster_addr || '-'}</strong></span>
              <span className="tabular-nums">{t.overview.colUptime}: <strong className="text-ink-1">{fmtDuration(selected.data.uptime)}</strong></span>
            </>
          ) : (
            <>
              <span>{t.overview.selectedWan}: <strong className="font-mono text-ink-1">{selected.data.name}</strong></span>
              <span>{t.overview.remote}: <strong className="font-mono text-ink-1">{selected.data.remote_addr}</strong></span>
              <span className="tabular-nums">{t.overview.buffered}: <strong className="text-ink-1">{fmtNum(selected.data.buffered)}</strong></span>
              <span className="tabular-nums">
                {t.overview.sentRecvDrop}: <strong className="text-ink-1">{fmtNum(selected.data.sent)} / {fmtNum(selected.data.received)} / {fmtNum(selected.data.dropped)}</strong>
              </span>
            </>
          )}
        </div>
      ) : null}
    </div>
  );
}
