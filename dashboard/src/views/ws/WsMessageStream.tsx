import { useMemo, useState } from 'react';
import { ChevronDown, ChevronRight } from 'lucide-react';
import { fmtJson } from '../../lib/format';
import { useI18n } from '../../lib/i18n';
import { CopyButton } from '../../components/CopyButton';
import { EmptyState } from '../../components/EmptyState';
import { Panel } from '../../components/UiPrimitives';

export interface WsPacketLog {
  id: number;
  dir: 'in' | 'out';
  time: string;
  topic: string;
  qos: number;
  retain: boolean;
  payload: string;
}

interface WsMessageStreamProps {
  messages: WsPacketLog[];
  onClear: () => void;
}

function formatPayloadPreview(raw: string, emptyLabel: string): { formatted: string; isJson: boolean } {
  try {
    return { formatted: fmtJson(JSON.parse(raw)), isJson: true };
  } catch {
    return { formatted: raw || emptyLabel, isJson: false };
  }
}

export function WsMessageStream({ messages, onClear }: WsMessageStreamProps) {
  const { t } = useI18n();
  const [filter, setFilter] = useState('');
  const [expanded, setExpanded] = useState<Record<number, boolean>>({});

  const visible = useMemo(() => {
    const q = filter.trim().toLowerCase();
    if (!q) return messages;
    return messages.filter(
      (m) => m.topic.toLowerCase().includes(q) || m.payload.toLowerCase().includes(q),
    );
  }, [filter, messages]);

  const toggle = (id: number) => {
    setExpanded((prev) => ({ ...prev, [id]: !prev[id] }));
  };

  return (
    <Panel
      title={t.wsClient.streamTitle}
      subtitle={t.wsClient.streamSub}
      actions={
        <>
          <input
            type="search"
            value={filter}
            onChange={(e) => setFilter(e.target.value)}
            placeholder={t.wsClient.filterPlaceholder}
            aria-label={t.wsClient.filterPlaceholder}
            className="w-full sm:w-[210px]"
          />
          <button type="button" className="btn" onClick={onClear}>
            {t.wsClient.clearLog}
          </button>
        </>
      }
    >
      {visible.length ? (
        <div className="divide-y divide-line border-t border-line max-h-[600px] overflow-y-auto">
          {visible.map((m) => {
            const isOpen = Boolean(expanded[m.id]);
            const preview = isOpen ? formatPayloadPreview(m.payload, t.wsClient.empty) : null;
            return (
              <div key={m.id} className="py-2.5">
                <div className="flex items-start justify-between gap-2">
                  <button
                    type="button"
                    onClick={() => toggle(m.id)}
                    className="flex items-center gap-2 min-w-0 text-left flex-1 cursor-pointer"
                  >
                    {isOpen ? (
                      <ChevronDown className="w-4 h-4 text-ink-3 shrink-0" />
                    ) : (
                      <ChevronRight className="w-4 h-4 text-ink-3 shrink-0" />
                    )}
                    <span
                      className={[
                        't-sm font-mono font-semibold shrink-0',
                        m.dir === 'in' ? 'text-accent' : 'text-series-2',
                      ].join(' ')}
                    >
                      {m.dir === 'in' ? t.wsClient.received : t.wsClient.sent}
                    </span>
                    <span className="t-sm tabular-nums text-ink-3 shrink-0">{m.time}</span>
                    <span className="t-sm font-mono font-semibold text-ink-1 truncate">{m.topic}</span>
                  </button>
                  <div className="flex items-center gap-2 shrink-0 t-sm text-ink-2 tabular-nums">
                    <span>QoS {m.qos}</span>
                    {m.retain ? <span className="text-warn font-semibold">R</span> : null}
                  </div>
                </div>

                {!isOpen ? (
                  <p className="pl-6 mt-1 t-sm font-mono text-ink-2 truncate">
                    {m.payload || t.wsClient.empty}
                  </p>
                ) : (
                  <div className="pl-6 mt-2 flex flex-col gap-2">
                    <pre className="code-box">{preview?.formatted}</pre>
                    <div className="flex gap-2">
                      <CopyButton value={m.topic} label={t.common.copy} toastMessage={t.clients.topicCopied} />
                      <CopyButton value={m.payload} label={t.wsClient.payload} toastMessage={t.wsClient.payloadCopied} />
                    </div>
                  </div>
                )}
              </div>
            );
          })}
        </div>
      ) : (
        <EmptyState title={t.wsClient.noMessages} />
      )}
    </Panel>
  );
}
