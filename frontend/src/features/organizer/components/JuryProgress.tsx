import { useTranslation } from 'react-i18next';

import type { ContestStatistics } from '../../../shared/api/types';
import Strip from '../../../shared/ui/Strip';
import {
  formatDateTime,
  type DateLanguage,
} from '../../../shared/utils/formatDate';
import type { Stage } from '../stage';
import './JuryProgress.css';

interface JuryProgressProps {
  jury: ContestStatistics['jury'];
  stage: Stage;
  // When entries close (`entriesClose`).
  closes: Date;
}

// The contest's judges and, once judging has started, the ratings they
// gave against one from each judge for each paid submission. Before then
// it says when judging starts.
export default function JuryProgress({
  jury,
  stage,
  closes,
}: JuryProgressProps) {
  const { t, i18n } = useTranslation();
  const language: DateLanguage = i18n.resolvedLanguage === 'sl' ? 'sl' : 'en';
  const judging = stage === 'judging' || stage === 'published';
  // Floored, so the bar never reads 100 % before every rating is in.
  const percent =
    jury.expected_ratings > 0
      ? Math.floor((jury.ratings / jury.expected_ratings) * 100)
      : 0;

  return (
    <div className="organizer-jury">
      <p className="organizer-jury__judges body">
        {t('organizer_overview_judges', { count: jury.judges })}
      </p>
      {!judging ? (
        <p className="organizer-jury__note small">
          {t('organizer_overview_jury_not_started', {
            date: formatDateTime(closes, language),
          })}
        </p>
      ) : jury.expected_ratings === 0 ? (
        <p className="organizer-jury__note small">
          {t('organizer_overview_jury_nothing')}
        </p>
      ) : (
        <div className="organizer-jury__progress">
          <Strip
            value={jury.ratings}
            max={jury.expected_ratings}
            tick
            label={t('organizer_overview_ratings_label')}
          />
          <p className="organizer-jury__count body-dense">
            {t('organizer_overview_ratings', {
              given: jury.ratings,
              count: jury.expected_ratings,
              percent,
            })}
          </p>
        </div>
      )}
    </div>
  );
}
