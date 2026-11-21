import { useTranslation } from 'react-i18next';

import Strip from '../../../shared/ui/Strip';
import { stages, type Stage } from '../stage';

// The design system's StageChip: the stage's name after a strip with a
// segment for each stage up to it, inverted for the last stage.
export default function ContestStage({ stage }: { stage: Stage }) {
  const { t } = useTranslation();
  return (
    <div
      className={
        stage === 'published'
          ? 'rl-stage-chip rl-stage-chip--final'
          : 'rl-stage-chip'
      }
    >
      {/* The stage's name says what the strip shows. */}
      <Strip
        segments={stages.length}
        filled={stages.indexOf(stage) + 1}
        decorative
      />
      {t(`organizer_stage_${stage}`)}
    </div>
  );
}
