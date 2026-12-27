import { useState } from 'react';
import { useI18n } from '../lib/i18n';
import { SegmentedControl } from '../components/SegmentedControl';
import { SectionHead } from '../components/UiPrimitives';
import { A2aPanel } from './ext/A2aPanel';
import { ExtSubPanel } from './ext/ExtSubPanel';
import { PskPanel } from './ext/PskPanel';

interface ExtensionsHubViewProps {
  pollMs: number;
  refreshSeq: number;
}

export function ExtensionsHubView({ pollMs, refreshSeq }: ExtensionsHubViewProps) {
  const { t } = useI18n();
  const [tab, setTab] = useState<'psk' | 'a2a' | 'extsub'>('psk');
  const [manualSeq, setManualSeq] = useState(0);
  const seq = refreshSeq + manualSeq;

  return (
    <div className="flex flex-col gap-5">
      <SectionHead
        title={t.extensionsHub.title}
        subtitle={t.extensionsHub.subtitle}
        actions={
          <>
            <SegmentedControl
              className="max-w-full overflow-x-auto"
              ariaLabel={t.extensionsHub.tabAria}
              value={tab}
              onChange={setTab}
              options={[
                { value: 'psk', label: t.extensionsHub.pskTab },
                { value: 'a2a', label: t.extensionsHub.a2aTab },
                { value: 'extsub', label: t.extensionsHub.extSubTab },
              ]}
            />
            <button type="button" className="btn" onClick={() => setManualSeq((n) => n + 1)}>
              {t.common.refresh}
            </button>
          </>
        }
      />

      {tab === 'psk' ? (
        <PskPanel pollMs={pollMs} refreshSeq={seq} />
      ) : tab === 'a2a' ? (
        <A2aPanel pollMs={pollMs} refreshSeq={seq} />
      ) : (
        <ExtSubPanel pollMs={pollMs} refreshSeq={seq} />
      )}
    </div>
  );
}
