import { useEffect, useState } from 'react';
import { api } from '../lib/api';
import { useI18n } from '../lib/i18n';
import type { MetricsHistoryPoint, MetricsHistoryResponse } from '../types/api';
import type { TelemetryHistory } from '../views/OverviewView';
import { SegmentedControl } from './SegmentedControl';
import { ThroughputChart } from './ThroughputChart';

type TrendWindow = 'live' | '15m' | '1h' | '6h';

interface OverviewChartsRowProps {
  liveHistory: TelemetryHistory;
  refreshSeq: number;
}

function normalizePoints(res: MetricsHistoryResponse | MetricsHistoryPoint[]): TelemetryHistory | null {
  const raw = Array.isArray(res) ? res : (res.points || res.samples || res.data || []);
  if (!raw.length) return null;
  const ts: number[] = [];
  const inRate: number[] = [];
  const outRate: number[] = [];
  const conns: number[] = [];
  for (const pt of raw) {
    const rawTs = Number(pt.ts ?? pt.timestamp_ms ?? pt.timestamp ?? 0);
    ts.push(rawTs > 0 && rawTs < 1e12 ? rawTs * 1000 : rawTs);
    inRate.push(Number(pt.in_rate ?? pt.received_msg_rate ?? 0));
    outRate.push(Number(pt.out_rate ?? pt.sent_msg_rate ?? 0));
    conns.push(Number(pt.connections ?? pt.conns ?? 0));
  }
  return { ts, inRate, outRate, conns };
}

export function OverviewChartsRow({ liveHistory, refreshSeq }: OverviewChartsRowProps) {
  const { t } = useI18n();
  const [windowRange, setWindowRange] = useState<TrendWindow>('live');
  const [remoteHistory, setRemoteHistory] = useState<TelemetryHistory | null>(null);
  const [usingFallback, setUsingFallback] = useState(false);

  useEffect(() => {
    if (windowRange === 'live') {
      setRemoteHistory(null);
      setUsingFallback(false);
      return;
    }
    const ctrl = new AbortController();
    api<MetricsHistoryResponse | MetricsHistoryPoint[]>(
      `/api/v5/metrics/history?window=${windowRange}`,
      { signal: ctrl.signal, silentAuth: true },
    )
      .then((res) => {
        const parsed = normalizePoints(res);
        setRemoteHistory(parsed);
        setUsingFallback(!parsed);
      })
      .catch(() => {
        if (!ctrl.signal.aborted) {
          setRemoteHistory(null);
          setUsingFallback(true);
        }
      });
    return () => ctrl.abort();
  }, [windowRange, refreshSeq]);

  const series = windowRange === 'live' || !remoteHistory ? liveHistory : remoteHistory;

  return (
    <div className="flex flex-col gap-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <SegmentedControl
          ariaLabel={t.overview.trendRangeAria}
          value={windowRange}
          onChange={setWindowRange}
          options={[
            { value: 'live', label: t.overview.rangeLive },
            { value: '15m', label: t.overview.range15m },
            { value: '1h', label: t.overview.range1h },
            { value: '6h', label: t.overview.range6h },
          ]}
        />
        {usingFallback ? (
          <span className="t-sm text-ink-3">{t.overview.historyFallback}</span>
        ) : null}
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        <ThroughputChart
          id="spark-in"
          title={t.overview.inboundThroughput}
          series={series.inRate}
          timestamps={series.ts}
          unit=" msg/s"
          color="var(--accent)"
        />
        <ThroughputChart
          id="spark-out"
          title={t.overview.outboundThroughput}
          series={series.outRate}
          timestamps={series.ts}
          unit=" msg/s"
          color="var(--series-2)"
        />
        <ThroughputChart
          id="spark-conn"
          title={t.overview.activeConnections}
          series={series.conns}
          timestamps={series.ts}
          unit=""
          color="var(--series-3)"
        />
      </div>
    </div>
  );
}
