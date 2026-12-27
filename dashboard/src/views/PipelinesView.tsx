import { useState } from 'react';
import { useI18n } from '../lib/i18n';
import { SegmentedControl } from '../components/SegmentedControl';
import { SectionHead } from '../components/UiPrimitives';
import { MessageTransformPanel } from './pipelines/MessageTransformPanel';
import { SchemaValidationPanel } from './pipelines/SchemaValidationPanel';

interface PipelinesViewProps {
  pollMs: number;
  refreshSeq: number;
}

export function PipelinesView({ pollMs, refreshSeq }: PipelinesViewProps) {
  const { t } = useI18n();
  const [tab, setTab] = useState<'validation' | 'transform'>('validation');
  const [manualSeq, setManualSeq] = useState(0);

  return (
    <div className="flex flex-col gap-5">
      <SectionHead
        title={t.pipelines.title}
        subtitle={t.pipelines.subtitle}
        actions={
          <>
            <SegmentedControl
              className="max-w-full overflow-x-auto"
              ariaLabel={t.pipelines.tabAria}
              value={tab}
              onChange={setTab}
              options={[
                { value: 'validation', label: t.pipelines.validationTab },
                { value: 'transform', label: t.pipelines.transformTab },
              ]}
            />
            <button type="button" className="btn" onClick={() => setManualSeq((n) => n + 1)}>
              {t.common.refresh}
            </button>
          </>
        }
      />

      {tab === 'validation' ? (
        <SchemaValidationPanel pollMs={pollMs} refreshSeq={refreshSeq + manualSeq} />
      ) : (
        <MessageTransformPanel pollMs={pollMs} refreshSeq={refreshSeq + manualSeq} />
      )}
    </div>
  );
}
