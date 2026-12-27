import { useCallback, useState } from 'react';
import { HeartPulse, Plus, Search } from 'lucide-react';
import { api, usePoll } from '../../lib/api';
import { encPath, fmtNum, fmtTime } from '../../lib/format';
import { useI18n } from '../../lib/i18n';
import type { A2aRegistryMetrics, AgentCard, Paginated } from '../../types/api';
import { useConfirm } from '../../components/ConfirmDialog';
import { Drawer } from '../../components/Drawer';
import { EmptyState } from '../../components/EmptyState';
import { useToast } from '../../components/Toast';
import { Field, KvGrid, Panel } from '../../components/UiPrimitives';

interface A2aListResponse extends Paginated<AgentCard> {
  metrics?: A2aRegistryMetrics;
}

const EMPTY_FILTER = { namespace: '', capability: '', skill: '', query: '' };
const EMPTY_FORM = {
  agent_id: '',
  namespace: 'default',
  name: '',
  version: '1.0.0',
  description: '',
  capabilities: 'streaming, tools',
  mqtt_inbox_topic: '',
  endpoint: '',
  ttl_secs: '60',
};

export function A2aPanel({ pollMs, refreshSeq }: { pollMs: number; refreshSeq: number }) {
  const { t } = useI18n();
  const confirm = useConfirm();
  const notify = useToast();

  const [agents, setAgents] = useState<AgentCard[]>([]);
  const [metrics, setMetrics] = useState<A2aRegistryMetrics>({});
  const [filter, setFilter] = useState(EMPTY_FILTER);
  const [activeFilter, setActiveFilter] = useState(EMPTY_FILTER);
  const [drawerOpen, setDrawerOpen] = useState(false);
  const [form, setForm] = useState(EMPTY_FORM);

  const load = useCallback(
    async (signal?: AbortSignal) => {
      const qs = new URLSearchParams();
      if (activeFilter.namespace.trim()) qs.set('namespace', activeFilter.namespace.trim());
      if (activeFilter.capability.trim()) qs.set('capability', activeFilter.capability.trim());
      if (activeFilter.skill.trim()) qs.set('skill', activeFilter.skill.trim());
      if (activeFilter.query.trim()) qs.set('query', activeFilter.query.trim());

      const hasFilter = Array.from(qs.keys()).length > 0;
      const [allRes, discRes] = await Promise.all([
        api<A2aListResponse>('/api/v5/a2a/agents', { signal }).catch(() => ({ data: [], metrics: {} })),
        hasFilter
          ? api<Paginated<AgentCard>>(`/api/v5/a2a/discover?${qs.toString()}`, { signal }).catch(() => ({ data: [] }))
          : Promise.resolve(null),
      ]);
      setMetrics(allRes.metrics || {});
      setAgents(discRes ? discRes.data || [] : allRes.data || []);
    },
    [activeFilter],
  );

  const reload = usePoll(load, pollMs, true, refreshSeq);

  const registerAgent = async () => {
    const agentId = form.agent_id.trim();
    if (!agentId) return notify(t.extensionsHub.agentIdRequired, 'error');
    const capabilities = form.capabilities.split(',').map((s) => s.trim()).filter(Boolean);
    const body = {
      agent_id: agentId,
      namespace: form.namespace.trim() || 'default',
      name: form.name.trim() || agentId,
      version: form.version.trim() || '1.0.0',
      description: form.description.trim(),
      capabilities,
      skills: [],
      mqtt_inbox_topic: form.mqtt_inbox_topic.trim(),
      endpoint: form.endpoint.trim() || undefined,
      ttl_secs: Math.max(1, Number(form.ttl_secs) || 60),
    };
    try {
      await api('/api/v5/a2a/agents', { method: 'POST', body: JSON.stringify(body) });
      setForm(EMPTY_FORM);
      setDrawerOpen(false);
      notify(t.extensionsHub.agentRegistered);
      reload();
    } catch (err) {
      notify(err instanceof Error ? err.message : t.extensionsHub.agentRegisterFailed, 'error');
    }
  };

  const sendHeartbeat = async (card: AgentCard) => {
    try {
      await api(`/api/v5/a2a/agents/${encPath(card.agent_id)}/heartbeat?namespace=${encPath(card.namespace)}`, {
        method: 'POST',
        body: JSON.stringify({ namespace: card.namespace }),
      });
      notify(t.extensionsHub.heartbeatOk);
      reload();
    } catch (err) {
      notify(err instanceof Error ? err.message : t.extensionsHub.heartbeatFailed, 'error');
    }
  };

  const deleteAgent = async (card: AgentCard) => {
    const ok = await confirm({
      title: t.extensionsHub.agentDeleteTitle,
      message: `${t.extensionsHub.agentDeleteMsg} (${card.namespace}/${card.agent_id})`,
      confirmLabel: t.common.delete,
      danger: true,
    });
    if (!ok) return;
    try {
      await api(`/api/v5/a2a/agents/${encPath(card.agent_id)}?namespace=${encPath(card.namespace)}`, {
        method: 'DELETE',
      });
      notify(t.extensionsHub.agentDeleted);
      reload();
    } catch (err) {
      notify(err instanceof Error ? err.message : t.extensionsHub.agentDeleteFailed, 'error');
    }
  };

  return (
    <div className="flex flex-col gap-5">
      <Panel title={t.extensionsHub.discoverTitle} subtitle={t.extensionsHub.discoverSub}>
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3 mb-3">
          <Field label={t.extensionsHub.filterNamespace}>
            <input className="font-mono" value={filter.namespace} onChange={(e) => setFilter((f) => ({ ...f, namespace: e.target.value }))} placeholder="default" />
          </Field>
          <Field label={t.extensionsHub.filterCapability}>
            <input className="font-mono" value={filter.capability} onChange={(e) => setFilter((f) => ({ ...f, capability: e.target.value }))} placeholder="streaming" />
          </Field>
          <Field label={t.extensionsHub.filterSkill}>
            <input className="font-mono" value={filter.skill} onChange={(e) => setFilter((f) => ({ ...f, skill: e.target.value }))} placeholder="sql-query" />
          </Field>
          <Field label={t.extensionsHub.filterQuery}>
            <input value={filter.query} onChange={(e) => setFilter((f) => ({ ...f, query: e.target.value }))} placeholder={t.common.search} />
          </Field>
        </div>
        <div className="flex flex-wrap gap-2">
          <button type="button" className="btn btn-primary" onClick={() => setActiveFilter({ ...filter })}>
            <Search className="w-3.5 h-3.5" />
            <span>{t.extensionsHub.discoverBtn}</span>
          </button>
          <button type="button" className="btn" onClick={() => { setFilter(EMPTY_FILTER); setActiveFilter(EMPTY_FILTER); }}>
            {t.common.reset}
          </button>
        </div>
      </Panel>

      <Panel
        title={t.extensionsHub.a2aTitle}
        subtitle={t.extensionsHub.a2aSub}
        actions={
          <button type="button" className="btn btn-primary" onClick={() => setDrawerOpen(true)}>
            <Plus className="w-3.5 h-3.5" />
            <span>{t.extensionsHub.registerAgent}</span>
          </button>
        }
      >
        <div className="mb-4">
          <KvGrid
            cols={3}
            items={[
              { label: t.extensionsHub.metricActiveAgents, value: fmtNum(metrics.registered_agents ?? agents.length), numeric: true },
              { label: t.extensionsHub.metricRegistrations, value: fmtNum(metrics.registrations_total), numeric: true },
              { label: t.extensionsHub.metricHeartbeats, value: fmtNum(metrics.heartbeats_total), numeric: true },
              { label: t.extensionsHub.metricDiscoveries, value: fmtNum(metrics.discoveries_total), numeric: true },
              { label: t.extensionsHub.metricExpired, value: fmtNum(metrics.expired_total), numeric: true },
            ]}
          />
        </div>

        {agents.length ? (
          <div className="overflow-x-auto">
            <table className="data-table">
              <thead>
                <tr>
                  <th scope="col">{t.extensionsHub.agentCol}</th>
                  <th scope="col">{t.extensionsHub.namespace}</th>
                  <th scope="col">{t.extensionsHub.filterCapability}</th>
                  <th scope="col">{t.extensionsHub.inboxTopic}</th>
                  <th scope="col">{t.extensionsHub.ttlHeartbeatCol}</th>
                  <th scope="col">{t.common.actions}</th>
                </tr>
              </thead>
              <tbody>
                {agents.map((a) => (
                  <tr key={`${a.namespace}:${a.agent_id}`}>
                    <td>
                      <div className="font-mono font-semibold">{a.agent_id}</div>
                      <div className="t-sm text-ink-2">{a.name} v{a.version}</div>
                      {a.description ? <div className="t-sm text-ink-3">{a.description}</div> : null}
                    </td>
                    <td className="font-mono">{a.namespace}</td>
                    <td>
                      <div className="flex flex-wrap gap-1 max-w-[220px]">
                        {(a.capabilities || []).length
                          ? a.capabilities.map((cap) => (
                              <span key={cap} className="px-1.5 py-0.5 rounded bg-subtle border border-line font-mono t-sm">
                                {cap}
                              </span>
                            ))
                          : '-'}
                      </div>
                    </td>
                    <td>
                      <div className="font-mono t-sm break-all">{a.mqtt_inbox_topic || '-'}</div>
                      {a.endpoint ? <div className="font-mono t-sm text-ink-2 break-all">{a.endpoint}</div> : null}
                    </td>
                    <td className="tabular-nums font-mono">
                      {a.ttl_secs}s / {fmtTime(a.last_heartbeat_ms)}
                    </td>
                    <td>
                      <div className="inline-flex items-center gap-1.5">
                        <button type="button" className="btn" onClick={() => sendHeartbeat(a)}>
                          <HeartPulse className="w-3.5 h-3.5" />
                          <span>{t.extensionsHub.heartbeat}</span>
                        </button>
                        <button type="button" className="btn btn-danger" onClick={() => deleteAgent(a)}>
                          {t.common.delete}
                        </button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <EmptyState title={t.extensionsHub.noAgents} description={t.extensionsHub.noAgentsDesc} />
        )}
      </Panel>

      <Drawer open={drawerOpen} title={t.extensionsHub.registerAgent} subtitle="POST /api/v5/a2a/agents" onClose={() => setDrawerOpen(false)}>
        <div className="flex flex-col gap-3.5">
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <Field label={t.extensionsHub.agentId}>
              <input className="font-mono" value={form.agent_id} onChange={(e) => setForm((f) => ({ ...f, agent_id: e.target.value }))} placeholder="planner-01" />
            </Field>
            <Field label={t.extensionsHub.namespace}>
              <input className="font-mono" value={form.namespace} onChange={(e) => setForm((f) => ({ ...f, namespace: e.target.value }))} placeholder="default" />
            </Field>
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <Field label={t.extensionsHub.agentName}>
              <input value={form.name} onChange={(e) => setForm((f) => ({ ...f, name: e.target.value }))} placeholder={t.extensionsHub.agentName} />
            </Field>
            <Field label={t.extensionsHub.version}>
              <input className="font-mono" value={form.version} onChange={(e) => setForm((f) => ({ ...f, version: e.target.value }))} placeholder="1.0.0" />
            </Field>
          </div>
          <Field label={t.common.description}>
            <input value={form.description} onChange={(e) => setForm((f) => ({ ...f, description: e.target.value }))} />
          </Field>
          <Field label={t.extensionsHub.capabilities}>
            <input className="font-mono" value={form.capabilities} onChange={(e) => setForm((f) => ({ ...f, capabilities: e.target.value }))} placeholder={t.extensionsHub.capabilitiesPlaceholder} />
          </Field>
          <Field label={t.extensionsHub.inboxTopic}>
            <input className="font-mono" value={form.mqtt_inbox_topic} onChange={(e) => setForm((f) => ({ ...f, mqtt_inbox_topic: e.target.value }))} placeholder={t.extensionsHub.inboxPlaceholder} />
          </Field>
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <Field label={t.extensionsHub.endpoint}>
              <input className="font-mono" value={form.endpoint} onChange={(e) => setForm((f) => ({ ...f, endpoint: e.target.value }))} placeholder={t.extensionsHub.endpointPlaceholder} />
            </Field>
            <Field label={t.extensionsHub.ttlSecs}>
              <input type="number" min={1} max={86400} value={form.ttl_secs} onChange={(e) => setForm((f) => ({ ...f, ttl_secs: e.target.value }))} />
            </Field>
          </div>
          <div className="flex justify-end gap-2 pt-3 border-t border-line">
            <button type="button" className="btn" onClick={() => setDrawerOpen(false)}>{t.common.cancel}</button>
            <button type="button" className="btn btn-primary" onClick={registerAgent}>{t.common.create}</button>
          </div>
        </div>
      </Drawer>
    </div>
  );
}
