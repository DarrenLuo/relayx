import { useState, type PointerEvent } from 'react';
import { fmtNum, fmtRate, fmtTime } from '../lib/format';
import { useI18n } from '../lib/i18n';

interface ThroughputChartProps {
  id: string;
  title: string;
  series: number[];
  timestamps: number[];
  unit?: string;
  color: string;
}

function niceCeiling(v: number): number {
  if (v <= 5) return Math.max(4, Math.ceil(v));
  const exp = Math.pow(10, Math.floor(Math.log10(v)));
  const norm = v / exp;
  const step = norm <= 1.5 ? 1.5 : norm <= 2 ? 2 : norm <= 5 ? 5 : 10;
  return step * exp;
}

function compactTick(v: number): string {
  if (v >= 1_000_000) return `${(v / 1_000_000).toFixed(1)}M`;
  if (v >= 1_000) return `${(v / 1_000).toFixed(v >= 10_000 ? 0 : 1)}k`;
  return Number.isInteger(v) ? String(v) : v.toFixed(1);
}

export function ThroughputChart({
  id,
  title,
  series,
  timestamps,
  unit = '/s',
  color,
}: ThroughputChartProps) {
  const { t } = useI18n();
  const [hoverIdx, setHoverIdx] = useState<number | null>(null);
  const vals = series.length ? series : [0];
  const latest = vals[vals.length - 1] ?? 0;
  const yMax = niceCeiling(Math.max(1, ...vals));
  const yMid = yMax / 2;

  const W = 380;
  const H = 122;
  const padL = 48;
  const padR = 8;
  const padT = 10;
  const padB = 16;
  const plotW = W - padL - padR;
  const plotH = H - padT - padB;

  const pts = vals.map((v, i) => ({
    x: padL + (i / Math.max(1, vals.length - 1)) * plotW,
    y: padT + plotH - (Math.max(0, v) / yMax) * plotH,
    v,
    t: timestamps[i] ?? 0,
  }));

  const lineD = pts.map((p, i) => `${i === 0 ? 'M' : 'L'}${p.x.toFixed(1)},${p.y.toFixed(1)}`).join(' ');
  const areaD = `${lineD} L${(padL + plotW).toFixed(1)},${(padT + plotH).toFixed(1)} L${padL},${(padT + plotH).toFixed(1)} Z`;

  const onPointer = (e: PointerEvent<SVGRectElement>) => {
    const svg = e.currentTarget.ownerSVGElement;
    if (!svg) return;
    const rect = svg.getBoundingClientRect();
    if (!rect.width) return;
    const svgX = ((e.clientX - rect.left) / rect.width) * W;
    const ratio = Math.min(1, Math.max(0, (svgX - padL) / plotW));
    setHoverIdx(Math.round(ratio * (pts.length - 1)));
  };

  const activePt = hoverIdx !== null ? pts[hoverIdx] : null;

  return (
    <div className="bg-surface border border-line rounded-lg px-4 pt-3.5 pb-3 min-w-0">
      <div className="flex items-baseline justify-between gap-2 mb-2">
        <span className="t-sm font-semibold text-ink-2">{title}</span>
        <strong className="t-body font-bold text-ink-1 tabular-nums">
          {unit ? fmtRate(latest, unit) : fmtNum(latest)}
        </strong>
      </div>
      <div className="relative w-full">
        <svg
          id={id}
          viewBox={`0 0 ${W} ${H}`}
          className="w-full h-[122px] block overflow-visible"
          role="img"
          aria-label={`${title}: latest ${unit ? fmtRate(latest, unit) : fmtNum(latest)}`}
        >
          {[0, 0.5, 1].map((frac) => {
            const y = padT + plotH - frac * plotH;
            const tickVal = frac === 0 ? 0 : frac === 0.5 ? yMid : yMax;
            return (
              <g key={frac}>
                <line x1={padL} y1={y} x2={padL + plotW} y2={y} stroke="var(--border)" strokeWidth={1} />
                <text
                  x={padL - 6}
                  y={y + 4}
                  textAnchor="end"
                  fill="var(--ink-3)"
                  fontSize={13}
                  className="tabular-nums"
                >
                  {compactTick(tickVal)}
                </text>
              </g>
            );
          })}
          <path d={areaD} fill={color} fillOpacity={0.12} />
          <path d={lineD} fill="none" stroke={color} strokeWidth={2} strokeLinejoin="round" strokeLinecap="round" />
          {activePt ? (
            <>
              <line
                x1={activePt.x}
                y1={padT}
                x2={activePt.x}
                y2={padT + plotH}
                stroke="var(--border-strong)"
                strokeWidth={1}
                strokeDasharray="3 3"
              />
              <circle
                cx={activePt.x}
                cy={activePt.y}
                r={3.5}
                fill={color}
                stroke="var(--bg-surface)"
                strokeWidth={1.5}
              />
            </>
          ) : null}
          <rect
            x={padL}
            y={padT}
            width={plotW}
            height={plotH}
            fill="transparent"
            className="cursor-crosshair"
            onPointerMove={onPointer}
            onPointerDown={onPointer}
            onPointerLeave={() => setHoverIdx(null)}
          />
        </svg>
        {activePt ? (
          <div className="pointer-events-none absolute top-1 right-1.5 bg-surface border border-line-strong rounded-md px-2 py-0.5 t-sm text-ink-1 tabular-nums">
            {unit ? fmtRate(activePt.v, unit) : fmtNum(activePt.v)}
            {activePt.t ? ` ${t.dialogs.atTime} ${fmtTime(activePt.t)}` : ''}
          </div>
        ) : null}
      </div>
    </div>
  );
}
