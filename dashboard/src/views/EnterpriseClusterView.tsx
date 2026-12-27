import { useCallback, useState } from 'react';
import { api, usePoll } from '../lib/api';
import { encPath, fmtJson, fmtNum } from '../lib/format';
import { useI18n } from '../lib/i18n';
import type { ClusterLinkInfo, ClusterRaftInfo, Paginated, RebalanceStatus } from '../types/api';
import { useConfirm } from '../components/ConfirmDialog';
import { EmptyState } from '../components/EmptyState';
import { useToast } from '../components/Toast';
import { Field, Panel, SectionHead, StatusTag } from '../components/UiPrimitives';

interface EnterpriseClusterViewProps {
  pollMs: number;
  refreshSeq: number;
}

export function EnterpriseClusterView({ pollMs, refreshSeq }: EnterpriseClusterViewProps) {
  const { t } = useI18n();
  const [links, setLinks] = useState<ClusterLinkInfo[]>([]);
  const [reb, setReb] = useState<RebalanceStatus>({});
  const [voters, setVoters] = useState<string[]>([]);

  const [clName, setClName] = useState('');
  const [clRemote, setClRemote] = useState('');
  const [clTopics, setClTopics] = useState('');
  const [clCid, setClCid] = useState('');
  const [clMaxBuf, setClMaxBuf] = useState('10000');

  const [connRate, setConnRate] = useState('500');
  const [sessRate, setSessRate] = useState('500');

  const [rvNode, setRvNode] = useState('');
  const [rvAddr, setRvAddr] = useState('');

  const confirm = useConfirm();
  const notify = useToast();

  const load = useCallback(async (signal?: AbortSignal) => {
    const [linkRes, rebRes, raftRes] = await Promise.all([
      api<Paginated<ClusterLinkInfo>>('/api/v5/cluster/links', { signal }),
      api<RebalanceStatus>('/api/v5/load_rebalance/status', { signal }),
      api<ClusterRaftInfo>('/api/v5/cluster/raft', { signal }),
    ]);
    setLinks(linkRes.data || []);
    setReb(rebRes || {});
    const vList = Array.isArray(raftRes?.raft?.voters) ? raftRes.raft.voters : (raftRes?.core_nodes || []);
    setVoters(vList);
  }, []);

  const reload = usePoll(load, pollMs, true, refreshSeq);

  const createLink = async () => {
    try {
      const topics = clTopics.split(',').map((s) => s.trim()).filter(Boolean);
      await api('/api/v5/cluster/links', {
        method: 'POST',
        body: JSON.stringify({
          name: clName.trim(),
          remote_addr: clRemote.trim(),
          topics,
          client_id: clCid.trim() || null,
          max_buffer_messages: Number(clMaxBuf) || 10000,
        }),
      });
      setClName('');
      setClRemote('');
      notify(t.cluster.linkAdded);
      reload();
    } catch (err) {
      notify(err instanceof Error ? err.message : t.cluster.opFail, 'error');
    }
  };

  const deleteLink = async (name: string) => {
    const ok = await confirm({
      title: t.cluster.deleteLinkTitle,
      message: t.cluster.deleteLinkMsg.replace('{name}', name),
      confirmLabel: t.cluster.deleteLinkConfirm,
      danger: true,
    });
    if (!ok) return;
    try {
      await api(`/api/v5/cluster/links/${encPath(name)}`, { method: 'DELETE' });
      notify(t.cluster.linkRemoved);
      reload();
    } catch (err) {
      notify(err instanceof Error ? err.message : t.cluster.opFail, 'error');
    }
  };

  const startRebalance = async () => {
    try {
      await api('/api/v5/load_rebalance/start', {
        method: 'POST',
        body: JSON.stringify({
          conn_evict_rate: Number(connRate) || 500,
          sess_evict_rate: Number(sessRate) || 500,
        }),
      });
      notify(t.cluster.rebalanceStarted);
      reload();
    } catch (err) {
      notify(err instanceof Error ? err.message : t.cluster.opFail, 'error');
    }
  };

  const stopRebalance = async () => {
    try {
      await api('/api/v5/load_rebalance/stop', { method: 'POST', body: '{}' });
      notify(t.cluster.rebalanceStopped);
      reload();
    } catch (err) {
      notify(err instanceof Error ? err.message : t.cluster.opFail, 'error');
    }
  };

  const addVoter = async () => {
    try {
      await api('/api/v5/cluster/raft/voters', {
        method: 'POST',
        body: JSON.stringify({ node_id: rvNode.trim(), cluster_addr: rvAddr.trim() }),
      });
      setRvNode('');
      setRvAddr('');
      notify(t.cluster.voterAdded);
      reload();
    } catch (err) {
      notify(err instanceof Error ? err.message : t.cluster.opFail, 'error');
    }
  };

  const removeVoter = async (nodeId: string) => {
    const ok = await confirm({
      title: t.cluster.removeVoterTitle,
      message: t.cluster.removeVoterMsg.replace('{id}', nodeId),
      confirmLabel: t.cluster.removeVoterConfirm,
      danger: true,
    });
    if (!ok) return;
    try {
      await api(`/api/v5/cluster/raft/voters/${encPath(nodeId)}`, { method: 'DELETE' });
      notify(t.cluster.voterRemoved.replace('{id}', nodeId));
      reload();
    } catch (err) {
      notify(err instanceof Error ? err.message : t.cluster.opFail, 'error');
    }
  };

  const phase = reb.phase || 'idle';
  const phaseLabel = phase === 'running' ? t.common.running : phase === 'idle' ? t.overview.idle : phase;

  return (
    <div className="flex flex-col gap-5">
      <SectionHead
        title={t.cluster.title}
        subtitle={t.cluster.subtitle}
        actions={
          <button type="button" className="btn" onClick={reload}>
            {t.common.refresh}
          </button>
        }
      />

      <Panel title={t.cluster.linksTitle} subtitle={t.cluster.linksSub}>
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-[1fr_1.2fr_1.4fr_1fr_120px_auto] gap-2.5 items-end mb-4">
          <Field label={t.cluster.linkName}>
            <input className="font-mono" value={clName} onChange={(e) => setClName(e.target.value)} placeholder="eu-west" />
          </Field>
          <Field label={t.cluster.remoteAddr}>
            <input className="font-mono" value={clRemote} onChange={(e) => setClRemote(e.target.value)} placeholder="10.0.2.10:1883" />
          </Field>
          <Field label={t.cluster.topicsCsv}>
            <input className="font-mono" value={clTopics} onChange={(e) => setClTopics(e.target.value)} placeholder="factory/#,alerts/#" />
          </Field>
          <Field label={t.cluster.clientId}>
            <input className="font-mono" value={clCid} onChange={(e) => setClCid(e.target.value)} placeholder="link-eu-west" />
          </Field>
          <Field label={t.cluster.maxBuffer}>
            <input type="number" min={0} value={clMaxBuf} onChange={(e) => setClMaxBuf(e.target.value)} />
          </Field>
          <button type="button" className="btn btn-primary" onClick={createLink}>
            {t.cluster.addLink}
          </button>
        </div>

        {links.length ? (
          <div className="overflow-x-auto">
            <table className="data-table">
              <thead>
                <tr>
                  <th scope="col">{t.common.name}</th>
                  <th scope="col">{t.overview.remote}</th>
                  <th scope="col">{t.cluster.colTopics}</th>
                  <th scope="col">{t.common.status}</th>
                  <th scope="col">{t.cluster.colBuffered}</th>
                  <th scope="col">{t.overview.sentRecvDrop}</th>
                  <th scope="col">{t.cluster.colLoops}</th>
                  <th scope="col">{t.common.actions}</th>
                </tr>
              </thead>
              <tbody>
                {links.map((l) => (
                  <tr key={l.name}>
                    <td className="font-mono font-semibold">{l.name}</td>
                    <td className="font-mono">{l.remote_addr}</td>
                    <td className="font-mono">{(l.topics || []).join(', ') || '*'}</td>
                    <td>
                      <StatusTag label={l.connected ? t.common.connected : t.common.connecting} tone={l.connected ? 'ok' : 'warn'} />
                    </td>
                    <td className="tabular-nums">{fmtNum(l.buffered ?? l.metrics?.buffered)}</td>
                    <td className="tabular-nums">
                      {fmtNum(l.sent)} / {fmtNum(l.received)} / {fmtNum(l.dropped)}
                    </td>
                    <td className="tabular-nums">{fmtNum(l.loop_prevented ?? l.metrics?.loop_prevented)}</td>
                    <td>
                      <button type="button" className="btn btn-danger" onClick={() => deleteLink(l.name)}>
                        {t.common.delete}
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <EmptyState title={t.cluster.noLinks} />
        )}
      </Panel>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <Panel
          title={t.cluster.rebalanceTitle}
          subtitle={t.cluster.rebalanceSub}
          actions={<StatusTag label={phaseLabel} tone={phase === 'running' ? 'warn' : 'ok'} />}
        >
          <div className="grid grid-cols-2 sm:grid-cols-[1fr_1fr_auto_auto] gap-2.5 items-end mb-4">
            <Field label={t.cluster.connEvictRate}>
              <input type="number" min={1} value={connRate} onChange={(e) => setConnRate(e.target.value)} />
            </Field>
            <Field label={t.cluster.sessEvictRate}>
              <input type="number" min={1} value={sessRate} onChange={(e) => setSessRate(e.target.value)} />
            </Field>
            <button type="button" className="btn btn-primary" onClick={startRebalance}>
              {t.common.start}
            </button>
            <button type="button" className="btn btn-danger" onClick={stopRebalance}>
              {t.common.stop}
            </button>
          </div>
          <pre className="code-box">{fmtJson(reb)}</pre>
        </Panel>

        <Panel title={t.cluster.raftTitle} subtitle={t.cluster.raftSub}>
          <div className="grid grid-cols-1 sm:grid-cols-[1fr_1.3fr_auto] gap-2.5 items-end mb-4">
            <Field label={t.cluster.coreNodeId}>
              <input className="font-mono" value={rvNode} onChange={(e) => setRvNode(e.target.value)} placeholder="core4" />
            </Field>
            <Field label={t.overview.colClusterAddr}>
              <input className="font-mono" value={rvAddr} onChange={(e) => setRvAddr(e.target.value)} placeholder="10.0.1.14:5369" />
            </Field>
            <button type="button" className="btn btn-primary" onClick={addVoter}>
              {t.cluster.addVoter}
            </button>
          </div>

          {voters.length ? (
            <div className="overflow-x-auto">
              <table className="data-table">
                <thead>
                  <tr>
                    <th scope="col">{t.cluster.colVoterId}</th>
                    <th scope="col">{t.common.actions}</th>
                  </tr>
                </thead>
                <tbody>
                  {voters.map((v) => (
                    <tr key={v}>
                      <td className="font-mono font-semibold">{v}</td>
                      <td>
                        <button type="button" className="btn btn-danger" onClick={() => removeVoter(v)}>
                          {t.cluster.removeVoter}
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : (
            <EmptyState title={t.cluster.noVoters} />
          )}
        </Panel>
      </div>
    </div>
  );
}
