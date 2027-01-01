import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  api, apiProbe, AUTH_SYNC_KEY, clearAuth, exchangeSsoCode, getAuthState, hydrateAuthSession, isDevGuest,
  logout, onAuthRequired, resetSessionRequests, usePoll,
} from './lib/api';
import { I18nProvider, useI18n } from './lib/i18n';
import type {
  BrokerMetrics, BrokerStats, ClusterLinkInfo, ClusterOverview,
  ClusterRaftInfo, MonitorCurrent, NodeStatus, Paginated, ReadyProbe,
} from './types/api';
import { ActiveTabView } from './components/ActiveTabView';
import { AuthDialog } from './components/AuthDialog';
import { CommandPalette, type PaletteCommand } from './components/CommandPalette';
import { ConfirmProvider } from './components/ConfirmDialog';
import { NAV_ITEMS, Shell, type TabId, type TopbarMeta } from './components/Shell';
import { ToastProvider, useToast } from './components/Toast';
import { LoginView } from './views/LoginView';
import type { TelemetryHistory } from './views/OverviewView';

const THEME_KEY = 'relayx_theme';
const HISTORY_LEN = 40;
const VALID_TABS = new Set<TabId>(NAV_ITEMS.map((i) => i.id));

function readHashTab(): TabId {
  const raw = window.location.hash.replace(/^#/, '') as TabId;
  return VALID_TABS.has(raw) ? raw : 'overview';
}

function isLoginRoute(): boolean {
  return window.location.hash.split('?')[0] === '#login';
}

function isSsoCallback(): boolean {
  return window.location.hash.split('?')[0] === '#sso-callback';
}

function ConsoleApp({ syncAuth }: { syncAuth: () => void }) {
  const { t, toggleLang } = useI18n();
  const notify = useToast();
  const [activeTab, setActiveTab] = useState<TabId>(() => readHashTab());
  const [loginHash, setLoginHash] = useState<boolean>(() => isLoginRoute());
  const [theme, setTheme] = useState<'light' | 'dark'>(() =>
    localStorage.getItem(THEME_KEY) === 'dark' ? 'dark' : 'light',
  );
  const [pollMs, setPollMs] = useState<number>(2000);
  const [refreshSeq, setRefreshSeq] = useState(0);
  const [authState] = useState(getAuthState);
  const [devGuest] = useState(isDevGuest);
  const [authOpen, setAuthOpen] = useState(false);
  const [paletteOpen, setPaletteOpen] = useState(false);

  const [status, setStatus] = useState<NodeStatus | null>(null);
  const [stats, setStats] = useState<BrokerStats | null>(null);
  const [metrics, setMetrics] = useState<BrokerMetrics | null>(null);
  const [cluster, setCluster] = useState<ClusterOverview | null>(null);
  const [monitor, setMonitor] = useState<MonitorCurrent | null>(null);
  const [raft, setRaft] = useState<ClusterRaftInfo | null>(null);
  const [links, setLinks] = useState<ClusterLinkInfo[]>([]);
  const [readyInfo, setReadyInfo] = useState<{ ok: boolean; label: string }>({ ok: true, label: 'Ready' });
  const [rulesCount, setRulesCount] = useState(0);

  const [history, setHistory] = useState<TelemetryHistory>(() => ({
    ts: Array<number>(HISTORY_LEN).fill(0),
    inRate: Array<number>(HISTORY_LEN).fill(0),
    outRate: Array<number>(HISTORY_LEN).fill(0),
    conns: Array<number>(HISTORY_LEN).fill(0),
  }));
  const prevSampleRef = useRef<{ ts: number; mIn: number; mOut: number } | null>(null);
  const statsRef = useRef<BrokerStats | null>(null);

  const showLogin =
    loginHash || (authState.mode === 'none' && (status?.auth_enforced !== false || !devGuest));

  useEffect(() => {
    document.documentElement.setAttribute('data-theme', theme);
    localStorage.setItem(THEME_KEY, theme);
  }, [theme]);

  useEffect(() => {
    if (!showLogin) return;
    const ctrl = new AbortController();
    api<NodeStatus>('/api/v5/status', { signal: ctrl.signal, silentAuth: true })
      .then((st) => setStatus(st))
      .catch(() => {});
    return () => ctrl.abort();
  }, [showLogin]);

  useEffect(() => {
    return onAuthRequired(() => {
      // A poll may invalidate the old session while the operator is signing in.
      // Keep the modal and its own request alive until it succeeds or is dismissed.
      if (authOpen) return;
      syncAuth();
      setAuthOpen(false);
      setLoginHash(true);
      if (window.location.hash !== '#login') window.history.replaceState(null, '', '#login');
    });
  }, [authOpen, syncAuth]);

  useEffect(() => {
    const onHash = () => {
      setLoginHash(isLoginRoute());
      setActiveTab(readHashTab());
    };
    const onKey = (e: KeyboardEvent) => {
      if (!showLogin && (e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        setPaletteOpen((v) => !v);
      }
    };
    window.addEventListener('hashchange', onHash);
    window.addEventListener('keydown', onKey);
    return () => {
      window.removeEventListener('hashchange', onHash);
      window.removeEventListener('keydown', onKey);
    };
  }, [showLogin]);

  const selectTab = useCallback((tab: TabId) => {
    setLoginHash(false);
    setActiveTab(tab);
    if (window.location.hash !== `#${tab}`) window.history.replaceState(null, '', `#${tab}`);
  }, []);

  const handleSignOut = useCallback(async () => {
    try {
      await logout();
    } catch (err) {
      if (err instanceof DOMException && err.name === 'AbortError') return;
      notify(err instanceof Error ? err.message : 'Sign-out failed.', 'error');
      return;
    }
    syncAuth();
    setAuthOpen(false);
    setLoginHash(true);
    window.history.replaceState(null, '', '#login');
    notify('Signed out');
  }, [notify, syncAuth]);

  const loadTopbar = useCallback(async (signal: AbortSignal) => {
    const [st, sta] = await Promise.all([
      api<NodeStatus>('/api/v5/status', { signal }),
      api<BrokerStats>('/api/v5/stats', { signal }),
    ]);
    const probe = st.ready === false ? await apiProbe<ReadyProbe>('/readyz', signal) : null;
    if (signal.aborted) return;
    setStatus(st);
    statsRef.current = sta;
    setStats(sta);
    setReadyInfo({
      ok: st.ready !== false,
      label: st.ready === false ? probe?.data?.reason || 'Not ready' : 'Ready',
    });
  }, []);

  const loadOverview = useCallback(async (signal: AbortSignal) => {
    const [met, clu, mon, raf, lnk] = await Promise.all([
      api<BrokerMetrics>('/api/v5/metrics', { signal }),
      api<ClusterOverview>('/api/v5/cluster', { signal }),
      api<MonitorCurrent>('/api/v5/monitor_current', { signal }).catch(() => null),
      api<ClusterRaftInfo>('/api/v5/cluster/raft', { signal }).catch(() => null),
      api<Paginated<ClusterLinkInfo>>('/api/v5/cluster/links', { signal, silentAuth: true }).catch(() => ({ data: [] })),
    ]);
    if (signal.aborted) return;
    setMetrics(met); setCluster(clu);
    setMonitor(mon); setRaft(raf); setLinks(lnk.data);

    const conns = Number(mon?.connections ?? statsRef.current?.['connections.count'] ?? 0);
    const mIn = Number(met['messages.received'] ?? 0);
    const mOut = Number(met['messages.sent'] ?? 0);
    const now = performance.now();

    let inRate = mon ? Number(mon.received_msg_rate ?? 0) : 0;
    let outRate = mon ? Number(mon.sent_msg_rate ?? 0) : 0;
    if (!mon && prevSampleRef.current) {
      const dt = Math.max(0.2, (now - prevSampleRef.current.ts) / 1000);
      inRate = Math.max(0, (mIn - prevSampleRef.current.mIn) / dt);
      outRate = Math.max(0, (mOut - prevSampleRef.current.mOut) / dt);
    }
    prevSampleRef.current = { ts: now, mIn, mOut };

    setHistory((prev) => ({
      ts: [...prev.ts.slice(-(HISTORY_LEN - 1)), Date.now()],
      inRate: [...prev.inRate.slice(-(HISTORY_LEN - 1)), inRate],
      outRate: [...prev.outRate.slice(-(HISTORY_LEN - 1)), outRate],
      conns: [...prev.conns.slice(-(HISTORY_LEN - 1)), conns],
    }));
  }, []);

  const triggerTopbarPoll = usePoll(loadTopbar, pollMs, !showLogin);
  const triggerOverviewPoll = usePoll(loadOverview, pollMs, !showLogin && activeTab === 'overview');

  const handleManualRefresh = useCallback(() => {
    triggerTopbarPoll();
    if (activeTab === 'overview') triggerOverviewPoll();
    setRefreshSeq((n) => n + 1);
  }, [activeTab, triggerTopbarPoll, triggerOverviewPoll]);

  const topbarMeta: TopbarMeta = {
    node: status?.node || t.common.connecting,
    role: status?.role || 'core',
    ready: readyInfo.ok,
    readyLabel: readyInfo.label,
    version: status?.version || '0.2.0',
    uptimeSecs: status?.uptime_secs ?? 0,
    counts: {
      clients: Number(stats?.['connections.count'] ?? 0),
      subs: Number(stats?.['subscriptions.count'] ?? 0),
      rules: rulesCount,
      alarms: Number(stats?.['alarms.active'] ?? 0),
    },
  };

  const commands = useMemo<PaletteCommand[]>(() => {
    const navCmds = NAV_ITEMS.map((item) => ({
      id: `nav-${item.id}`, label: t.nav[item.labelKey], meta: t.navGroups[item.groupKey], run: () => selectTab(item.id),
    }));
    const pollCmds = [1000, 2000, 5000, 0].map((ms) => ({
      id: `act-poll-${ms}`,
      label: ms ? `${t.dialogs.cmdPollPrefix} ${ms / 1000}s` : t.dialogs.cmdPollPause,
      meta: t.dialogs.catPolling,
      run: () => setPollMs(ms),
    }));
    return [
      ...navCmds,
      { id: 'act-refresh', label: t.dialogs.cmdRefresh, meta: t.dialogs.catAction, run: handleManualRefresh },
      { id: 'act-lang', label: t.dialogs.cmdLang, meta: t.dialogs.catLanguage, run: toggleLang },
      {
        id: 'act-theme',
        label: theme === 'dark' ? t.dialogs.cmdThemeLight : t.dialogs.cmdThemeDark,
        meta: t.dialogs.catAppearance,
        run: () => setTheme((cur) => (cur === 'dark' ? 'light' : 'dark')),
      },
      { id: 'act-auth', label: t.dialogs.cmdAuth, meta: t.dialogs.catSecurity, run: () => setAuthOpen(true) },
      { id: 'act-signout', label: t.dialogs.cmdSignOut, meta: t.dialogs.catSecurity, run: () => void handleSignOut() },
      ...pollCmds,
      {
        id: 'act-tls',
        label: t.dialogs.cmdTls,
        meta: t.dialogs.catListeners,
        run: () => {
          api<{ generation?: number }>('/api/v5/listeners/tls/reload', { method: 'POST', body: '{}' })
            .then((r) => notify(`TLS certificates reloaded (generation ${r.generation ?? 1})`))
            .catch((e) => notify(e instanceof Error ? e.message : 'TLS reload failed', 'error'));
        },
      },
    ];
  }, [handleManualRefresh, handleSignOut, notify, selectTab, t, theme, toggleLang]);

  if (showLogin) {
    return (
      <LoginView
        status={status}
        theme={theme}
        onChangeTheme={setTheme}
        onAuthenticated={() => {
          syncAuth();
          const target = isLoginRoute() ? 'overview' : readHashTab();
          setLoginHash(false);
          setActiveTab(target);
          window.history.replaceState(null, '', `#${target}`);
          setRefreshSeq((n) => n + 1);
        }}
      />
    );
  }

  return (
    <>
      <Shell
        activeTab={activeTab} onSelectTab={selectTab} meta={topbarMeta}
        pollMs={pollMs} onChangePoll={setPollMs} theme={theme} onChangeTheme={setTheme}
        authLabel={authState.mode === 'none' ? t.topbar.signIn : authState.label} onRefresh={handleManualRefresh}
        onOpenPalette={() => setPaletteOpen(true)} onOpenAuth={() => setAuthOpen(true)}
        onSignOut={() => void handleSignOut()}
      >
        <ActiveTabView
          activeTab={activeTab} pollMs={pollMs} refreshSeq={refreshSeq}
          status={status} stats={stats} metrics={metrics} cluster={cluster}
          monitor={monitor} raft={raft} links={links} history={history}
          onRefresh={handleManualRefresh} onRulesCountChange={setRulesCount}
        />
      </Shell>

      <CommandPalette open={paletteOpen} onClose={() => setPaletteOpen(false)} commands={commands} />
      <AuthDialog
        open={authOpen}
        onClose={() => {
          setAuthOpen(false);
          if (getAuthState().mode === 'none' && !isDevGuest()) syncAuth();
        }}
        onAuthChanged={syncAuth}
        onSignOut={() => void handleSignOut()}
      />
    </>
  );
}

function SessionScreen() {
  const { t } = useI18n();
  return (
    <main role="status" className="min-h-screen flex items-center justify-center bg-canvas text-ink-1 p-6">
      <div className="w-full max-w-[360px] bg-surface border border-line rounded-lg p-6 flex items-center gap-3.5">
        <div className="w-8 h-8 rounded-md bg-accent text-accent-ink grid place-items-center font-bold t-sm shrink-0">
          RX
        </div>
        <div className="min-w-0">
          <div className="t-heading font-semibold text-ink-1">RelayX</div>
          <p className="t-sm text-ink-2 mt-0.5">{t.login.connecting}</p>
        </div>
      </div>
    </main>
  );
}

export default function App() {
  // A generation also covers rotating credentials under the same username.
  const [authSessionKey, setAuthSessionKey] = useState(0);
  const syncAuth = useCallback(() => setAuthSessionKey((key) => key + 1), []);
  const [loadingSession, setLoadingSession] = useState(true);

  useEffect(() => {
    const saved = localStorage.getItem(THEME_KEY);
    document.documentElement.setAttribute('data-theme', saved === 'dark' ? 'dark' : 'light');
  }, []);

  useEffect(() => {
    let active = true;
    let pending: AbortController | undefined;
    const refreshSession = async () => {
      if (!active) return;
      pending?.abort();
      const ctrl = new AbortController();
      pending = ctrl;
      setLoadingSession(true);
      resetSessionRequests();
      const exchanging = isSsoCallback();
      try {
        if (exchanging) {
          const url = new URL(window.location.href);
          const code = new URLSearchParams(url.hash.split('?')[1]).get('code') || url.searchParams.get('code');
          url.searchParams.delete('code');
          url.hash = 'overview';
          window.history.replaceState(null, '', url);
          if (!code) throw new Error('Missing sign-in code');
          await exchangeSsoCode(code, ctrl.signal);
        } else {
          await hydrateAuthSession(ctrl.signal);
          if (getAuthState().mode !== 'none' && window.location.hash === '#login') {
            window.history.replaceState(null, '', '#overview');
          }
        }
      } catch (err) {
        if (ctrl.signal.aborted) return;
        clearAuth();
        const message = exchanging ? 'Single sign-on failed or expired. Please sign in again.'
          : err instanceof Error ? err.message : 'Unable to check the session.';
        window.history.replaceState(null, '', `#login?sso_error=${encodeURIComponent(message)}`);
      }
      if (ctrl.signal.aborted) return;
      syncAuth();
      setLoadingSession(false);
    };
    const onRoute = () => {
      if (isSsoCallback()) void refreshSession();
    };
    const onStorage = (event: StorageEvent) => {
      if (event.key === AUTH_SYNC_KEY) void refreshSession();
    };
    // Only the currently mounted effect may consume a one-use code in Strict Mode.
    queueMicrotask(refreshSession);
    window.addEventListener('hashchange', onRoute);
    window.addEventListener('storage', onStorage);
    return () => {
      active = false;
      pending?.abort();
      window.removeEventListener('hashchange', onRoute);
      window.removeEventListener('storage', onStorage);
    };
  }, [syncAuth]);

  return (
    <I18nProvider>
      <ToastProvider>
        {loadingSession ? <SessionScreen /> : (
          <ConfirmProvider key={authSessionKey}>
            <ConsoleApp syncAuth={syncAuth} />
          </ConfirmProvider>
        )}
      </ToastProvider>
    </I18nProvider>
  );
}
