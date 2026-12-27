import { useCallback, useEffect, useRef } from 'react';

const TOKEN_KEY = 'relayx_token';
const BASIC_KEY = 'relayx_basic';
const USER_KEY = 'relayx_user';
const ROLE_KEY = 'relayx_role';
const DEV_GUEST_KEY = 'relayx_dev_guest';

const LEGACY_TOKEN_KEY = 'rust_emqx_token';
const LEGACY_BASIC_KEY = 'rust_emqx_basic';
const LEGACY_USER_KEY = 'rust_emqx_user';
const LEGACY_ROLE_KEY = 'rust_emqx_role';
const LEGACY_DEV_GUEST_KEY = 'rust_emqx_dev_guest';

function readLocal(key: string, legacy: string): string {
  return localStorage.getItem(key) || localStorage.getItem(legacy) || '';
}

export interface AuthState {
  mode: 'none' | 'jwt' | 'basic';
  label: string;
  role?: string;
}

const authListeners = new Set<() => void>();
let authPrompted = false;

export function onAuthRequired(fn: () => void): () => void {
  authListeners.add(fn);
  return () => {
    authListeners.delete(fn);
  };
}

export function isDevGuest(): boolean {
  try {
    return (
      sessionStorage.getItem(DEV_GUEST_KEY) === '1' ||
      sessionStorage.getItem(LEGACY_DEV_GUEST_KEY) === '1'
    );
  } catch {
    return false;
  }
}

export function setDevGuest(enabled: boolean): void {
  try {
    if (enabled) {
      sessionStorage.setItem(DEV_GUEST_KEY, '1');
      authPrompted = false;
    } else {
      sessionStorage.removeItem(DEV_GUEST_KEY);
      sessionStorage.removeItem(LEGACY_DEV_GUEST_KEY);
    }
  } catch {
    // Ignore storage restriction errors
  }
}

export function getAuthState(): AuthState {
  const token = readLocal(TOKEN_KEY, LEGACY_TOKEN_KEY);
  const basic = readLocal(BASIC_KEY, LEGACY_BASIC_KEY);
  const user = readLocal(USER_KEY, LEGACY_USER_KEY);
  const role = readLocal(ROLE_KEY, LEGACY_ROLE_KEY) || undefined;
  if (token) return { mode: 'jwt', label: user || 'admin', role };
  if (basic) return { mode: 'basic', label: user || 'API key', role };
  return { mode: 'none', label: 'Sign in' };
}

export function setJwtAuth(token: string, username: string, role?: string): void {
  localStorage.setItem(TOKEN_KEY, token);
  localStorage.setItem(USER_KEY, username);
  if (role) localStorage.setItem(ROLE_KEY, role);
  else localStorage.removeItem(ROLE_KEY);
  localStorage.removeItem(BASIC_KEY);
  localStorage.removeItem(LEGACY_BASIC_KEY);
  setDevGuest(false);
  authPrompted = false;
}

export function setBasicAuth(appId: string, secretKey: string): void {
  localStorage.setItem(BASIC_KEY, btoa(`${appId}:${secretKey}`));
  localStorage.setItem(USER_KEY, appId);
  localStorage.removeItem(ROLE_KEY);
  localStorage.removeItem(TOKEN_KEY);
  localStorage.removeItem(LEGACY_TOKEN_KEY);
  setDevGuest(false);
  authPrompted = false;
}

export function clearAuth(): void {
  for (const k of [
    TOKEN_KEY, BASIC_KEY, USER_KEY, ROLE_KEY,
    LEGACY_TOKEN_KEY, LEGACY_BASIC_KEY, LEGACY_USER_KEY, LEGACY_ROLE_KEY,
  ]) {
    localStorage.removeItem(k);
  }
  setDevGuest(false);
}

export interface ApiOptions extends RequestInit {
  silentAuth?: boolean;
}

export async function api<T = unknown>(path: string, opts: ApiOptions = {}): Promise<T> {
  const { silentAuth, headers: rawHeaders, ...rest } = opts;
  const headers = new Headers(rawHeaders);
  if (!headers.has('content-type') && rest.body !== undefined) {
    headers.set('content-type', 'application/json');
  }
  const token = readLocal(TOKEN_KEY, LEGACY_TOKEN_KEY);
  const basic = readLocal(BASIC_KEY, LEGACY_BASIC_KEY);
  if (token) headers.set('authorization', `Bearer ${token}`);
  else if (basic) headers.set('authorization', `Basic ${basic}`);

  const resp = await fetch(path, { ...rest, headers });
  if (resp.status === 401) {
    if (!silentAuth) {
      clearAuth();
      if (!authPrompted) {
        authPrompted = true;
        for (const fn of authListeners) fn();
      }
    }
    throw new Error('Authentication required. Please sign in.');
  }
  if (resp.status === 204) return {} as T;

  const text = await resp.text();
  let data: unknown = {};
  try {
    data = text ? JSON.parse(text) : {};
  } catch {
    data = { raw: text };
  }
  if (!resp.ok) {
    const errObj = data as { message?: string; code?: string };
    throw new Error(errObj.message || errObj.code || `HTTP ${resp.status}`);
  }
  return data as T;
}

export async function apiProbe<T = unknown>(
  path: string,
  signal?: AbortSignal,
): Promise<{ ok: boolean; status: number; data: T | null }> {
  try {
    const resp = await fetch(path, { signal });
    const data = (await resp.json().catch(() => null)) as T | null;
    return { ok: resp.ok, status: resp.status, data };
  } catch {
    return { ok: false, status: 0, data: null };
  }
}

export function usePoll(
  task: (signal: AbortSignal) => Promise<void>,
  intervalMs: number,
  enabled = true,
  refreshKey?: unknown,
): () => void {
  const taskRef = useRef(task);
  taskRef.current = task;
  const ctrlRef = useRef<AbortController | null>(null);
  const timerRef = useRef<number | null>(null);

  const runNow = useCallback(() => {
    if (timerRef.current !== null) {
      window.clearTimeout(timerRef.current);
      timerRef.current = null;
    }
    ctrlRef.current?.abort();
    const ctrl = new AbortController();
    ctrlRef.current = ctrl;

    taskRef.current(ctrl.signal).catch((err: unknown) => {
      if (err instanceof DOMException && err.name === 'AbortError') return;
      console.warn('Poll cycle error:', err);
    }).finally(() => {
      if (ctrl.signal.aborted || !enabled || intervalMs <= 0 || document.hidden) return;
      timerRef.current = window.setTimeout(runNow, intervalMs);
    });
  }, [enabled, intervalMs]);

  useEffect(() => {
    if (!enabled) return undefined;
    runNow();
    const onVis = () => {
      if (document.hidden) {
        if (timerRef.current !== null) window.clearTimeout(timerRef.current);
      } else if (intervalMs > 0) {
        runNow();
      }
    };
    document.addEventListener('visibilitychange', onVis);
    return () => {
      document.removeEventListener('visibilitychange', onVis);
      if (timerRef.current !== null) window.clearTimeout(timerRef.current);
      ctrlRef.current?.abort();
    };
  }, [enabled, intervalMs, refreshKey, runNow]);

  return runNow;
}
