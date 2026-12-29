import { useCallback, useEffect, useRef } from 'react';

const DEV_GUEST_KEY = 'relayx_dev_guest';
export const AUTH_SYNC_KEY = 'relayx_auth_sync';

function purgeLegacyCredentials(): void {
  for (const key of ['relayx_token', 'relayx_basic', 'relayx_user', 'relayx_role']) {
    localStorage.removeItem(key);
  }
  for (const key of Object.keys(localStorage)) {
    if (key.startsWith('rust_emqx_')) localStorage.removeItem(key);
  }
}

purgeLegacyCredentials();

interface SessionUser {
  username: string;
  role: string;
}

type SessionInfo = { auth_enforced: boolean } & (
  | { authenticated: false }
  | ({ authenticated: true; mode: 'jwt' | 'api_key' } & SessionUser)
);

export interface AuthState {
  mode: 'none' | 'jwt' | 'api_key';
  label: string;
  role?: string;
}

const signedOut: AuthState = { mode: 'none', label: 'Sign in' };
let authState = signedOut;
const authListeners = new Set<() => void>();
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
}

export function onAuthRequired(fn: () => void): () => void {
  authListeners.add(fn);
  return () => {
    authListeners.delete(fn);
  };
}

export function isDevGuest(): boolean {
  return sessionStorage.getItem(DEV_GUEST_KEY) === '1';
}

export function setDevGuest(enabled: boolean): void {
  if (enabled) sessionStorage.setItem(DEV_GUEST_KEY, '1');
  else sessionStorage.removeItem(DEV_GUEST_KEY);
}

export function getAuthState(): AuthState {
  return authState;
}

function displaySession({ username, role }: SessionUser, mode: 'jwt' | 'api_key'): void {
  if (!username || !role || (mode !== 'jwt' && mode !== 'api_key')) throw new Error('Invalid session response.');
  setDevGuest(false);
  authState = { mode, label: username, role };
}

export async function hydrateAuthSession(signal?: AbortSignal): Promise<void> {
  const info = await api<SessionInfo>('/api/v5/session', { cache: 'no-store', signal, silentAuth: true });
  if (typeof info.authenticated !== 'boolean' || typeof info.auth_enforced !== 'boolean') {
    throw new Error('Invalid session response.');
  }
  if (info.authenticated) {
    displaySession(info, info.mode);
  } else {
    authState = signedOut;
    if (info.auth_enforced) setDevGuest(false);
  }
}

async function signIn(path: string, options: RequestInit, mode: 'jwt' | 'api_key'): Promise<void> {
  const user = await api<SessionUser>(path, { ...options, method: 'POST', cache: 'no-store', silentAuth: true });
  displaySession(user, mode);
  resetSessionRequests();
  localStorage.setItem(AUTH_SYNC_KEY, String(Date.now()));
}

export function login(username: string, password: string, ldap = false, signal?: AbortSignal): Promise<void> {
  return signIn(ldap ? '/api/v5/sso/ldap/login' : '/api/v5/login', {
    body: JSON.stringify({ username, password }), signal,
  }, 'jwt');
}

export function exchangeSsoCode(code: string, signal: AbortSignal): Promise<void> {
  return signIn('/api/v5/sso/exchange', { body: JSON.stringify({ code }), signal }, 'jwt');
}

export async function signInWithApiKey(appId: string, secretKey: string, signal?: AbortSignal): Promise<void> {
  if (!appId || appId.includes(':') || !secretKey.trim()) throw new Error('Enter a valid App ID and secret key.');
  const bytes = new TextEncoder().encode(`${appId}:${secretKey}`);
  const basic = btoa(Array.from(bytes, (byte) => String.fromCharCode(byte)).join(''));
  return signIn('/api/v5/login/api_key', { headers: { authorization: `Basic ${basic}` }, signal }, 'api_key');
}

export function clearAuth(): void {
  resetSessionRequests();
  authState = signedOut;
  purgeLegacyCredentials();
  setDevGuest(false);
}

export async function logout(): Promise<void> {
  await api('/api/v5/logout', { method: 'POST' });
  clearAuth();
  localStorage.setItem(AUTH_SYNC_KEY, String(Date.now()));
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
  const signal = silentAuth ? rest.signal : combineSignals(rest.signal ?? undefined, session.signal);
  try {
    const resp = await fetch(path, { ...rest, headers, signal, credentials: 'same-origin' });
    checkAborted(signal);
    if (resp.status === 401 && !silentAuth) {
      // Aborting the session prevents other in-flight requests from prompting again.
      clearAuth();
      for (const fn of authListeners) fn();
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
    const resp = await fetch(path, { signal, credentials: 'same-origin' });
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
