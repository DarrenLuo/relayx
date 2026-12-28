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

const AUTH_KEYS = [
  TOKEN_KEY, BASIC_KEY, USER_KEY, ROLE_KEY,
  LEGACY_TOKEN_KEY, LEGACY_BASIC_KEY, LEGACY_USER_KEY, LEGACY_ROLE_KEY,
];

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
let session = new AbortController();

// Old Safari and Firefox need explicit cleanup when a poll finishes before either signal aborts.
const signalCleanup = new WeakMap<AbortSignal, () => void>();

function combineSignals(a?: AbortSignal, b?: AbortSignal): AbortSignal {
  if (!a) return b ?? new AbortController().signal;
  if (!b || a === b || a.aborted) return a;
  if (b.aborted) return b;
  if (typeof AbortSignal.any === 'function') return AbortSignal.any([a, b]);

  const ctrl = new AbortController();
  const abort = (event: Event) => {
    cleanup();
    ctrl.abort((event.target as AbortSignal).reason);
  };
  const cleanup = () => {
    a.removeEventListener('abort', abort);
    b.removeEventListener('abort', abort);
    signalCleanup.delete(ctrl.signal);
  };
  a.addEventListener('abort', abort, { once: true });
  b.addEventListener('abort', abort, { once: true });
  signalCleanup.set(ctrl.signal, cleanup);
  return ctrl.signal;
}

function checkAborted(signal?: AbortSignal | null): void {
  if (signal?.aborted) throw signal.reason ?? new DOMException('Aborted', 'AbortError');
}

export function resetSessionRequests(): void {
  session.abort();
  session = new AbortController();
  authPrompted = false;
}

export function isAuthStorageKey(key: string | null): boolean {
  return key === null || AUTH_KEYS.includes(key);
}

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

export function getAuthFingerprint(): string {
  const { mode, label, role } = getAuthState();
  const credential = readLocal(TOKEN_KEY, LEGACY_TOKEN_KEY) || readLocal(BASIC_KEY, LEGACY_BASIC_KEY);
  return JSON.stringify([mode, credential, label, role]);
}

export function setJwtAuth(token: string, username: string, role?: string): void {
  resetSessionRequests();
  localStorage.setItem(TOKEN_KEY, token);
  localStorage.setItem(USER_KEY, username);
  if (role) localStorage.setItem(ROLE_KEY, role);
  else localStorage.removeItem(ROLE_KEY);
  localStorage.removeItem(BASIC_KEY);
  localStorage.removeItem(LEGACY_BASIC_KEY);
  localStorage.removeItem(LEGACY_ROLE_KEY);
  setDevGuest(false);
  authPrompted = false;
}

export async function signInWithApiKey(appId: string, secretKey: string, signal?: AbortSignal): Promise<void> {
  if (!appId || appId.includes(':') || !secretKey.trim()) throw new Error('Enter a valid App ID and secret key.');
  const bytes = new TextEncoder().encode(`${appId}:${secretKey}`);
  const basic = btoa(Array.from(bytes, (byte) => String.fromCharCode(byte)).join(''));
  const response = await fetch('/api/v5/login/api_key', {
    method: 'POST',
    headers: { authorization: `Basic ${basic}` },
    signal,
    cache: 'no-store',
  });
  checkAborted(signal);
  if (response.status === 401) throw new Error('Invalid App ID or secret key.');
  if (response.status !== 204) throw new Error(`API key check failed (HTTP ${response.status}).`);
  resetSessionRequests();
  localStorage.setItem(BASIC_KEY, basic);
  localStorage.setItem(USER_KEY, appId);
  localStorage.removeItem(ROLE_KEY);
  localStorage.removeItem(TOKEN_KEY);
  localStorage.removeItem(LEGACY_TOKEN_KEY);
  localStorage.removeItem(LEGACY_ROLE_KEY);
  setDevGuest(false);
  authPrompted = false;
}

export function clearAuth(): void {
  resetSessionRequests();
  for (const k of AUTH_KEYS) {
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

  const signal = silentAuth ? rest.signal : combineSignals(rest.signal ?? undefined, session.signal);
  try {
    const resp = await fetch(path, { ...rest, headers, signal });
    checkAborted(signal);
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
    checkAborted(signal);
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
  } finally {
    if (signal) signalCleanup.get(signal)?.();
  }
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
  const activeRef = useRef<(() => void) | null>(null);

  useEffect(() => {
    if (!enabled) return undefined;
    let current: AbortController | undefined;
    let timer: number | undefined;
    const runNow = () => {
      if (activeRef.current !== runNow) return;
      window.clearTimeout(timer);
      current?.abort();
      const ctrl = new AbortController();
      current = ctrl;
      taskRef.current(ctrl.signal).catch((err: unknown) => {
        if (err instanceof DOMException && err.name === 'AbortError') return;
        console.warn('Poll cycle error:', err);
      }).finally(() => {
        if (activeRef.current !== runNow || ctrl.signal.aborted || intervalMs <= 0 || document.hidden) return;
        timer = window.setTimeout(runNow, intervalMs);
      });
    };
    activeRef.current = runNow;
    runNow();
    const onVis = () => {
      if (document.hidden) {
        window.clearTimeout(timer);
      } else if (intervalMs > 0) {
        runNow();
      }
    };
    document.addEventListener('visibilitychange', onVis);
    return () => {
      document.removeEventListener('visibilitychange', onVis);
      activeRef.current = null;
      window.clearTimeout(timer);
      current?.abort();
    };
  }, [enabled, intervalMs, refreshKey]);

  return useCallback(() => activeRef.current?.(), []);
}
