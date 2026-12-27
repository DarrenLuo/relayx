export function encPath(segment: string | number): string {
  return encodeURIComponent(String(segment ?? ''));
}

export function fmtNum(value: number | undefined | null): string {
  const n = Number(value ?? 0);
  return Number.isFinite(n) ? n.toLocaleString() : '0';
}

export function fmtRate(value: number | undefined | null, unit = '/s'): string {
  const n = Number(value ?? 0);
  if (!Number.isFinite(n)) return `0${unit}`;
  const formatted = n >= 100 ? Math.round(n).toLocaleString() : n.toFixed(n % 1 === 0 ? 0 : 1);
  return `${formatted}${unit}`;
}

export function fmtBytes(bytes: number | undefined | null, suffix = ''): string {
  const n = Number(bytes ?? 0);
  if (!Number.isFinite(n) || n <= 0) return `0 B${suffix}`;
  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  let idx = 0;
  let val = n;
  while (val >= 1024 && idx < units.length - 1) {
    val /= 1024;
    idx += 1;
  }
  const rounded = val >= 100 || idx === 0 ? String(Math.round(val)) : val.toFixed(1);
  return `${rounded} ${units[idx]}${suffix}`;
}

export function fmtDuration(secs: number | undefined | null): string {
  const s = Math.max(0, Math.floor(Number(secs ?? 0)));
  if (s < 60) return `${s}s`;
  const m = Math.floor(s / 60);
  if (m < 60) return `${m}m ${s % 60}s`;
  const h = Math.floor(m / 60);
  if (h < 24) return `${h}h ${m % 60}m`;
  const d = Math.floor(h / 24);
  return `${d}d ${h % 24}h`;
}

export function fmtTime(ms: number | undefined | null): string {
  const d = new Date(Number(ms || Date.now()));
  return Number.isNaN(d.getTime()) ? '-' : d.toLocaleTimeString([], { hour12: false });
}

export function fmtJson(val: unknown): string {
  try {
    return JSON.stringify(val, null, 2);
  } catch {
    return String(val ?? '');
  }
}
