import { useTranslation } from 'react-i18next';

import type { ContestStatistics } from '../../../shared/api/types';
import Strip from '../../../shared/ui/Strip';
import './ContestFigures.css';

// A contest's totals as figures, each over its name: the authors with the
// number of accounts that entered them under it when the two differ, as when
// a teacher enters their students, and the paid submission sets as "3 of 5"
// over a strip of the share.
export default function ContestFigures({
  totals,
}: {
  totals: ContestStatistics['totals'];
}) {
  const { t } = useTranslation();
  const figures = [
    ['organizer_overview_photos', totals.photos],
    ['organizer_overview_submissions', totals.submissions],
  ] as const;
  return (
    <dl className="organizer-figures">
      {figures.map(([key, value]) => (
        <div key={key} className="organizer-figures__item">
          <dt className="organizer-figures__name small">{t(key)}</dt>
          <dd className="organizer-figures__value h2">{value}</dd>
        </div>
      ))}
      <div className="organizer-figures__item">
        <dt className="organizer-figures__name small">
          {t('organizer_overview_authors')}
        </dt>
        <dd className="organizer-figures__value h2">
          {totals.authors}
          {/* Read as one phrase, "12 from 9 accounts". */}
          {totals.accounts !== totals.authors && ' '}
          {totals.accounts !== totals.authors && (
            <span className="organizer-figures__detail small">
              {t('organizer_overview_from_accounts', {
                count: totals.accounts,
              })}
            </span>
          )}
        </dd>
      </div>
      <div className="organizer-figures__item">
        <dt className="organizer-figures__name small">
          {t('organizer_overview_paid_sets')}
        </dt>
        <dd className="organizer-figures__value h2">
          {t('organizer_overview_paid_of', {
            paid: totals.paid_submission_sets,
            total: totals.submission_sets,
          })}
          {totals.submission_sets > 0 && (
            <div className="organizer-figures__strip">
              {/* The figure says the same. */}
              <Strip
                value={totals.paid_submission_sets}
                max={totals.submission_sets}
                decorative
              />
            </div>
          )}
        </dd>
      </div>
    </dl>
  );
}
