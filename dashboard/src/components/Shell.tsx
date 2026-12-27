import { useState, type ReactNode } from 'react';
import {
  ChevronLeft, ChevronRight, LogOut, Menu, RefreshCw, Search, X,
} from 'lucide-react';
import { SegmentedControl } from './SegmentedControl';
import { fmtDuration, fmtNum } from '../lib/format';
import { useI18n } from '../lib/i18n';
import { NAV_GROUPS, NAV_ITEMS, type NavItem, type TabId, type TopbarMeta } from './navConfig';

export { NAV_ITEMS, type NavItem, type TabId, type TopbarMeta };

interface ShellProps {
  activeTab: TabId;
  onSelectTab: (tab: TabId) => void;
  meta: TopbarMeta;
  pollMs: number;
  onChangePoll: (ms: number) => void;
  theme: 'light' | 'dark';
  onChangeTheme: (theme: 'light' | 'dark') => void;
  authLabel: string;
  onRefresh: () => void;
  onOpenPalette: () => void;
  onOpenAuth: () => void;
  onSignOut: () => void;
  children: ReactNode;
}

export function Shell({
  activeTab,
  onSelectTab,
  meta,
  pollMs,
  onChangePoll,
  theme,
  onChangeTheme,
  authLabel,
  onRefresh,
  onOpenPalette,
  onOpenAuth,
  onSignOut,
  children,
}: ShellProps) {
  const { t, toggleLang } = useI18n();
  const [collapsed, setCollapsed] = useState(false);
  const [mobileOpen, setMobileOpen] = useState(false);

  const selectTab = (id: TabId) => {
    onSelectTab(id);
    setMobileOpen(false);
  };

  return (
    <div className="min-h-screen flex bg-canvas text-ink-1">
      <a
        href="#workspace-main"
        className="sr-only focus:not-sr-only focus:fixed focus:top-2 focus:left-2 focus:z-50 btn btn-primary"
      >
        {t.topbar.skipToMain}
      </a>

      {mobileOpen ? (
        <div
          className="fixed inset-0 z-40 bg-[var(--backdrop)] lg:hidden"
          onClick={() => setMobileOpen(false)}
          aria-hidden="true"
        />
      ) : null}

      <aside
        aria-label={t.topbar.navAria}
        className={[
          'bg-surface border-r border-line flex flex-col shrink-0 h-screen top-0 tr-transform',
          collapsed ? 'lg:w-[68px]' : 'lg:w-[248px]',
          'fixed lg:sticky inset-y-0 left-0 z-50 w-[264px]',
          mobileOpen ? 'translate-x-0' : '-translate-x-full lg:translate-x-0',
        ].join(' ')}
      >
        <div className="flex items-center justify-between gap-2 px-3.5 h-[54px] border-b border-line shrink-0">
          <div className="flex items-center gap-2.5 min-w-0">
            <div className="w-7 h-7 rounded-md bg-accent text-accent-ink grid place-items-center font-bold t-sm shrink-0">
              RX
            </div>
            {!collapsed ? (
              <div className="min-w-0">
                <div className="t-heading font-bold text-ink-1 leading-tight truncate">RelayX</div>
              </div>
            ) : null}
          </div>
          <button
            type="button"
            className="btn btn-ghost px-1.5 py-1 hidden lg:inline-flex"
            onClick={() => setCollapsed((c) => !c)}
            aria-label={collapsed ? t.topbar.expandSidebar : t.topbar.collapseSidebar}
          >
            {collapsed ? <ChevronRight className="w-4 h-4" /> : <ChevronLeft className="w-4 h-4" />}
          </button>
          <button
            type="button"
            className="btn btn-ghost px-1.5 py-1 lg:hidden"
            onClick={() => setMobileOpen(false)}
            aria-label={t.topbar.closeMenu}
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <nav className="flex-1 overflow-y-auto px-2.5 py-2.5">
          {NAV_GROUPS.map((groupKey) => (
            <div key={groupKey} className="mb-3">
              {!collapsed ? (
                <div className="px-2.5 pt-2 pb-1 t-sm font-semibold text-ink-3">{t.navGroups[groupKey]}</div>
              ) : null}
              {NAV_ITEMS.filter((i) => i.groupKey === groupKey).map((item) => {
                const Icon = item.icon;
                const active = activeTab === item.id;
                const label = t.nav[item.labelKey];
                const count = item.countKey ? meta.counts[item.countKey] : undefined;
                return (
                  <a
                    key={item.id}
                    href={`#${item.id}`}
                    title={collapsed ? label : undefined}
                    aria-current={active ? 'page' : undefined}
                    onClick={(e) => {
                      e.preventDefault();
                      selectTab(item.id);
                    }}
                    className={[
                      'flex items-center justify-between gap-2 px-2.5 py-1.5 rounded-md t-body mb-0.5 tr-color',
                      active
                        ? 'bg-accent-soft text-accent font-semibold'
                        : 'text-ink-2 font-medium hover:bg-subtle hover:text-ink-1',
                    ].join(' ')}
                  >
                    <span className="flex items-center gap-2.5 min-w-0">
                      <Icon className="w-4 h-4 shrink-0" />
                      {!collapsed ? <span className="truncate">{label}</span> : null}
                    </span>
                    {!collapsed && count !== undefined ? (
                      <span className="t-sm tabular-nums text-ink-3">{fmtNum(count)}</span>
                    ) : null}
                  </a>
                );
              })}
            </div>
          ))}
        </nav>
      </aside>

      <div className="flex-1 min-w-0 flex flex-col">
        <header className="sticky top-0 z-30 h-[54px] bg-surface border-b border-line px-2 sm:px-6 flex items-center justify-between gap-1.5 sm:gap-3">
          <div className="flex items-center gap-1.5 sm:gap-2.5 min-w-0 flex-1">
            <button
              type="button"
              className="btn btn-ghost px-1.5 py-1 lg:hidden shrink-0"
              onClick={() => setMobileOpen(true)}
              aria-label={t.topbar.openMenu}
            >
              <Menu className="w-4 h-4" />
            </button>
            <div className="flex items-center gap-2 min-w-0 t-sm">
              <span
                className={`w-2 h-2 rounded-full shrink-0 ${meta.ready ? 'bg-ok' : 'bg-danger'}`}
                aria-hidden="true"
              />
              <strong className="font-mono text-ink-1 truncate">{meta.node}</strong>
              <span className="w-px h-3.5 bg-line-strong hidden sm:inline-block" aria-hidden="true" />
              <span className="text-ink-2 hidden sm:inline">{meta.role}</span>
              <span className="w-px h-3.5 bg-line-strong hidden sm:inline-block" aria-hidden="true" />
              <span className={meta.ready ? 'text-ink-2 hidden sm:inline' : 'text-danger font-semibold'}>
                {meta.ready ? t.topbar.ready : meta.readyLabel}
              </span>
              <span className="w-px h-3.5 bg-line-strong hidden md:inline-block" aria-hidden="true" />
              <span className="text-ink-2 tabular-nums hidden md:inline">v{meta.version}</span>
              <span className="w-px h-3.5 bg-line-strong hidden xl:inline-block" aria-hidden="true" />
              <span className="text-ink-2 tabular-nums hidden xl:inline">{fmtDuration(meta.uptimeSecs)}</span>
            </div>
          </div>

          <div className="flex items-center gap-1 sm:gap-2 shrink-0">
            <button type="button" className="btn btn-subtle px-2 sm:px-3" onClick={onOpenPalette} aria-label={t.topbar.jump}>
              <Search className="w-3.5 h-3.5" />
              <span className="hidden sm:inline">{t.topbar.jump}</span>
              <kbd className="hidden md:inline font-mono t-sm text-ink-3 border border-line-strong rounded px-1 bg-surface">
                Ctrl K
              </kbd>
            </button>

            <SegmentedControl
              ariaLabel={t.topbar.pollingAria}
              className="hidden md:inline-flex"
              value={String(pollMs)}
              onChange={(v) => onChangePoll(Number(v))}
              options={[
                { value: '1000', label: '1s' },
                { value: '2000', label: '2s' },
                { value: '5000', label: '5s' },
                { value: '0', label: t.topbar.off },
              ]}
            />

            <button type="button" className="btn px-2 sm:px-3" onClick={onRefresh} aria-label={t.topbar.refresh}>
              <RefreshCw className="w-3.5 h-3.5" />
              <span className="hidden sm:inline">{t.topbar.refresh}</span>
            </button>

            <button
              type="button"
              className="btn btn-subtle px-2"
              onClick={toggleLang}
              aria-label={t.topbar.switchLang}
              title={t.topbar.switchLang}
            >
              {t.topbar.langShort}
            </button>

            <SegmentedControl
              ariaLabel={t.topbar.themeAria}
              value={theme}
              onChange={onChangeTheme}
              options={[
                { value: 'light', label: t.topbar.light },
                { value: 'dark', label: t.topbar.dark },
              ]}
            />

            <button type="button" className="btn px-2 sm:px-3" onClick={onOpenAuth}>
              {authLabel}
            </button>

            <button
              type="button"
              className="btn btn-ghost px-2 py-1 hidden sm:inline-flex"
              onClick={onSignOut}
              aria-label={t.topbar.signOut}
              title={t.topbar.signOut}
            >
              <LogOut className="w-4 h-4" />
            </button>
          </div>
        </header>

        <main id="workspace-main" tabIndex={-1} className="w-full min-w-0 max-w-[1440px] mx-auto px-3.5 sm:px-6 py-5 pb-12">
          {children}
        </main>
      </div>
    </div>
  );
}
