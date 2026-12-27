import { useRef, useState } from 'react';
import { Upload } from 'lucide-react';
import { api } from '../../lib/api';
import { encPath, fmtNum } from '../../lib/format';
import { useI18n } from '../../lib/i18n';
import type { PluginInfo } from '../../types/api';
import { useConfirm } from '../../components/ConfirmDialog';
import { Drawer } from '../../components/Drawer';
import { EmptyState } from '../../components/EmptyState';
import { SegmentedControl } from '../../components/SegmentedControl';
import { useToast } from '../../components/Toast';
import { Field, Panel, StatusTag } from '../../components/UiPrimitives';
import { readWasmOrWatFile, SAMPLE_WASM_WAT } from './wasmUtils';

interface PluginsPanelProps {
  plugins: PluginInfo[];
  onChanged: () => void;
}

export function PluginsPanel({ plugins, onChanged }: PluginsPanelProps) {
  const { t } = useI18n();
  const [plMode, setPlMode] = useState<'wasm' | 'rule'>('wasm');
  const [plName, setPlName] = useState('');
  const [plVer, setPlVer] = useState('1.0.0');
  const [plDesc, setPlDesc] = useState('');
  const [plHooks, setPlHooks] = useState('message.publish');
  const [plAuto, setPlAuto] = useState('true');
  const [plSource, setPlSource] = useState(SAMPLE_WASM_WAT);

  const [reloadTarget, setReloadTarget] = useState<PluginInfo | null>(null);
  const [reloadVer, setReloadVer] = useState('1.0.1');
  const [reloadSrc, setReloadSrc] = useState(SAMPLE_WASM_WAT);

  const installFileRef = useRef<HTMLInputElement | null>(null);
  const reloadFileRef = useRef<HTMLInputElement | null>(null);
  const confirm = useConfirm();
  const notify = useToast();

  const onPickFile = async (file: File | undefined, target: 'install' | 'reload') => {
    if (!file) return;
    try {
      const { content, kind } = await readWasmOrWatFile(file);
      if (target === 'install') setPlSource(content);
      else setReloadSrc(content);
      const kindLabel = kind === 'wasm' ? t.enterpriseOps.kindWasm : t.enterpriseOps.kindWat;
      notify(t.enterpriseOps.pluginLoaded.replace('{file}', file.name).replace('{kind}', kindLabel));
    } catch (err) {
      notify(err instanceof Error ? err.message : t.enterpriseOps.readFileFail, 'error');
    }
  };

  const installPlugin = async () => {
    try {
      const hooks = plHooks.split(',').map((s) => s.trim()).filter(Boolean);
      const manifest = {
        name: plName.trim(),
        version: plVer.trim() || '1.0.0',
        description: plDesc.trim(),
        hooks: hooks.length ? hooks : ['message.publish'],
      };
      const auto_start = plAuto === 'true';
      if (plMode === 'wasm') {
        await api('/api/v5/plugins/vm', {
          method: 'POST',
          body: JSON.stringify({ manifest, source: plSource.trim(), auto_start }),
        });
      } else {
        await api('/api/v5/plugins', {
          method: 'POST',
          body: JSON.stringify({ manifest, script: { rules: [] }, auto_start }),
        });
      }
      setPlName('');
      notify(plMode === 'wasm' ? t.enterpriseOps.wasmInstalled : t.enterpriseOps.ruleInstalled);
      onChanged();
    } catch (err) {
      notify(err instanceof Error ? err.message : t.cluster.opFail, 'error');
    }
  };

  const togglePlugin = async (p: PluginInfo) => {
    const act = p.status === 'running' ? 'stop' : 'start';
    try {
      await api(`/api/v5/plugins/${encPath(p.name)}/${act}`, { method: 'PUT', body: '{}' });
      const actLabel = act === 'stop' ? t.common.stop : t.common.start;
      notify(t.enterpriseOps.pluginToggled.replace('{name}', p.name).replace('{action}', actLabel));
      onChanged();
    } catch (err) {
      notify(err instanceof Error ? err.message : t.cluster.opFail, 'error');
    }
  };

  const submitReload = async () => {
    if (!reloadTarget) return;
    try {
      await api(`/api/v5/plugins/${encPath(reloadTarget.name)}/reload`, {
        method: 'PUT',
        body: JSON.stringify({
          manifest: {
            name: reloadTarget.name,
            version: reloadVer.trim() || '1.0.1',
            description: reloadTarget.description || '',
            hooks: reloadTarget.hooks || ['message.publish'],
          },
          source: reloadSrc.trim(),
        }),
      });
      notify(t.enterpriseOps.pluginReloaded.replace('{name}', reloadTarget.name));
      setReloadTarget(null);
      onChanged();
    } catch (err) {
      notify(err instanceof Error ? err.message : t.cluster.opFail, 'error');
    }
  };

  const uninstallPlugin = async (name: string) => {
    const ok = await confirm({
      title: t.enterpriseOps.uninstallTitle,
      message: t.enterpriseOps.uninstallMsg.replace('{name}', name),
      confirmLabel: t.enterpriseOps.uninstall,
      danger: true,
    });
    if (!ok) return;
    try {
      await api(`/api/v5/plugins/${encPath(name)}`, { method: 'DELETE' });
      notify(t.enterpriseOps.pluginUninstalled);
      onChanged();
    } catch (err) {
      notify(err instanceof Error ? err.message : t.cluster.opFail, 'error');
    }
  };

  return (
    <>
      <Panel
        title={t.enterpriseOps.pluginsTitle}
        subtitle={t.enterpriseOps.pluginsSub}
        actions={
          <SegmentedControl
            ariaLabel={t.enterpriseOps.modeAria}
            value={plMode}
            onChange={setPlMode}
            options={[
              { value: 'wasm', label: t.enterpriseOps.modeWasm },
              { value: 'rule', label: t.enterpriseOps.modeRule },
            ]}
          />
        }
      >
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-2.5 items-end mb-3">
          <Field label={t.enterpriseOps.pluginName}>
            <input className="font-mono" value={plName} onChange={(e) => setPlName(e.target.value)} placeholder="topic-guard" />
          </Field>
          <Field label={t.enterpriseOps.version}>
            <input className="font-mono" value={plVer} onChange={(e) => setPlVer(e.target.value)} />
          </Field>
          <Field label={t.enterpriseOps.hooksCsv}>
            <input className="font-mono" value={plHooks} onChange={(e) => setPlHooks(e.target.value)} />
          </Field>
          <Field label={t.common.description}>
            <input value={plDesc} onChange={(e) => setPlDesc(e.target.value)} placeholder={t.enterpriseOps.descPlaceholder} />
          </Field>
          <Field label={t.enterpriseOps.startup}>
            <select value={plAuto} onChange={(e) => setPlAuto(e.target.value)}>
              <option value="true">{t.enterpriseOps.autoStart}</option>
              <option value="false">{t.enterpriseOps.installedOnly}</option>
            </select>
          </Field>
        </div>

        {plMode === 'wasm' ? (
          <Field label={t.enterpriseOps.wasmSource} className="mb-3">
            <textarea rows={8} value={plSource} onChange={(e) => setPlSource(e.target.value)} />
          </Field>
        ) : null}

        <div className="flex flex-wrap items-center gap-2 mb-4">
          <button type="button" className="btn btn-primary" onClick={installPlugin}>
            {t.enterpriseOps.installPlugin}
          </button>
          {plMode === 'wasm' ? (
            <>
              <input
                ref={installFileRef}
                type="file"
                accept=".wat,.wasm,application/wasm,text/plain"
                className="hidden"
                onChange={(e) => { void onPickFile(e.target.files?.[0], 'install'); e.target.value = ''; }}
              />
              <button type="button" className="btn" onClick={() => installFileRef.current?.click()}>
                <Upload className="w-3.5 h-3.5" />
                <span>{t.enterpriseOps.loadWasmFile}</span>
              </button>
              <button type="button" className="btn btn-subtle" onClick={() => setPlSource(SAMPLE_WASM_WAT)}>
                {t.enterpriseOps.resetSample}
              </button>
            </>
          ) : null}
        </div>

        {plugins.length ? (
          <div className="overflow-x-auto">
            <table className="data-table">
              <thead>
                <tr>
                  <th scope="col">{t.common.name}</th>
                  <th scope="col">{t.enterpriseOps.version}</th>
                  <th scope="col">{t.common.status}</th>
                  <th scope="col">{t.enterpriseOps.colExecErr}</th>
                  <th scope="col">{t.enterpriseOps.colFuel}</th>
                  <th scope="col">{t.wasmPool.colLatencyPool}</th>
                  <th scope="col">{t.common.actions}</th>
                </tr>
              </thead>
              <tbody>
                {plugins.map((p) => {
                  const statusLabel = p.status === 'running' ? t.common.running : p.status === 'stopped' ? t.common.stopped : p.status;
                  const avgUs = p.metrics?.avg_exec_us;
                  const latencyStr = avgUs !== undefined && Number.isFinite(avgUs) ? `${avgUs.toFixed(1)} us` : '-';
                  const poolStr = p.metrics?.pooling_enabled === undefined ? '' : p.metrics.pooling_enabled ? t.wasmPool.pooled : t.wasmPool.onDemand;
                  return (
                    <tr key={p.name}>
                      <td className="font-mono font-semibold">{p.name}</td>
                      <td className="font-mono">{p.version}</td>
                      <td><StatusTag label={statusLabel} tone={p.status === 'running' ? 'ok' : 'warn'} /></td>
                      <td className="tabular-nums">{fmtNum(p.metrics?.executions)} / {fmtNum(p.metrics?.errors)}</td>
                      <td className="tabular-nums">{fmtNum(p.metrics?.total_fuel_consumed)}</td>
                      <td className="tabular-nums font-mono">{poolStr ? `${latencyStr} | ${poolStr}` : latencyStr}</td>
                      <td>
                        <div className="inline-flex gap-1.5">
                          <button type="button" className="btn" onClick={() => togglePlugin(p)}>
                            {p.status === 'running' ? t.common.stop : t.common.start}
                          </button>
                          <button
                            type="button"
                            className="btn btn-subtle"
                            onClick={() => { setReloadTarget(p); setReloadVer(p.version); setReloadSrc(SAMPLE_WASM_WAT); }}
                          >
                            {t.common.reload}
                          </button>
                          <button type="button" className="btn btn-danger" onClick={() => uninstallPlugin(p.name)}>
                            {t.enterpriseOps.uninstall}
                          </button>
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        ) : (
          <EmptyState title={t.enterpriseOps.noPlugins} />
        )}
      </Panel>

      <Drawer
        open={reloadTarget !== null}
        title={reloadTarget ? `${t.enterpriseOps.hotReloadTitle}: ${reloadTarget.name}` : t.enterpriseOps.hotReloadTitle}
        subtitle="PUT /api/v5/plugins/{name}/reload"
        onClose={() => setReloadTarget(null)}
      >
        <div className="flex flex-col gap-4">
          <Field label={t.enterpriseOps.version}>
            <input className="font-mono" value={reloadVer} onChange={(e) => setReloadVer(e.target.value)} />
          </Field>
          <Field label={t.enterpriseOps.wasmSource}>
            <textarea rows={9} value={reloadSrc} onChange={(e) => setReloadSrc(e.target.value)} />
          </Field>
          <div className="flex flex-wrap items-center gap-2 pt-2 border-t border-line">
            <input
              ref={reloadFileRef}
              type="file"
              accept=".wat,.wasm,application/wasm,text/plain"
              className="hidden"
              onChange={(e) => { void onPickFile(e.target.files?.[0], 'reload'); e.target.value = ''; }}
            />
            <button type="button" className="btn btn-primary" onClick={submitReload}>
              {t.enterpriseOps.reloadWasmBtn}
            </button>
            <button type="button" className="btn" onClick={() => reloadFileRef.current?.click()}>
              <Upload className="w-3.5 h-3.5" />
              <span>{t.enterpriseOps.loadWasmFile}</span>
            </button>
            <button type="button" className="btn btn-subtle" onClick={() => setReloadSrc(SAMPLE_WASM_WAT)}>
              {t.enterpriseOps.resetSample}
            </button>
          </div>
        </div>
      </Drawer>
    </>
  );
}
