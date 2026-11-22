import { useId, useState } from 'react';
import { useTranslation } from 'react-i18next';

import Button from '../../../shared/ui/Button';
import Table, {
  TableBody,
  TableCell,
  TableHead,
  TableRow,
} from '../../../shared/ui/Table';
import {
  formatDate,
  type DateLanguage,
} from '../../../shared/utils/formatDate';
import { axisMax, type SubmissionDay } from '../dailySubmissions';
import './DailyChart.css';

// Above this many days the bars are a pixel apart instead of two, so a
// long contest still fits a phone.
const denseDays = 60;

// The submissions per day as columns on one baseline, the axis from 0 to a
// round number, and the first and the last day under it. A pointer on a
// day shows its date and count. Assistive technology reads a summary, and
// "Show as table" lists every day. `days` holds at least one day.
export default function DailyChart({
  days,
}: {
  days: readonly SubmissionDay[];
}) {
  const { t, i18n } = useTranslation();
  const language: DateLanguage = i18n.resolvedLanguage === 'sl' ? 'sl' : 'en';
  const tableId = useId();
  const [tableShown, setTableShown] = useState(false);
  const [first] = days;
  const last = days.at(-1);
  if (first === undefined || last === undefined) {
    throw new Error('DailyChart needs at least one day');
  }
  const total = days.reduce((sum, { submissions }) => sum + submissions, 0);
  const busiest = days.reduce((top, day) =>
    day.submissions > top.submissions ? day : top,
  );
  const top = axisMax(busiest.submissions);
  const date = (day: Date) => formatDate(day, language);

  return (
    <div className="organizer-chart">
      <div
        className="organizer-chart__plot"
        role="img"
        aria-label={t('organizer_overview_daily_summary', {
          from: date(first.day),
          to: date(last.day),
          count: total,
          busiest: date(busiest.day),
          most: busiest.submissions,
        })}
      >
        <div className="organizer-chart__axis mono-caption">
          <span>{top}</span>
          <span>0</span>
        </div>
        <div
          className={
            days.length > denseDays
              ? 'organizer-chart__bars organizer-chart__bars--dense'
              : 'organizer-chart__bars'
          }
        >
          {days.map(({ day, submissions }) => (
            <span
              key={day.getTime()}
              className="organizer-chart__day"
              title={t('organizer_overview_daily_day', {
                date: date(day),
                count: submissions,
              })}
            >
              {submissions > 0 && (
                <span
                  className="organizer-chart__bar"
                  style={{ height: `${(submissions / top) * 100}%` }}
                />
              )}
            </span>
          ))}
        </div>
        <div className="organizer-chart__dates mono-caption">
          <span>{date(first.day)}</span>
          {days.length > 1 && <span>{date(last.day)}</span>}
        </div>
      </div>
      <div className="organizer-chart__toggle">
        <Button
          variant="quiet"
          size="small"
          aria-expanded={tableShown}
          aria-controls={tableId}
          onPress={() => setTableShown((shown) => !shown)}
        >
          {t(
            tableShown
              ? 'organizer_overview_daily_hide_table'
              : 'organizer_overview_daily_show_table',
          )}
        </Button>
      </div>
      <div id={tableId} hidden={!tableShown}>
        {tableShown && (
          <Table label={t('organizer_overview_daily')}>
            <TableHead>
              <TableRow>
                <TableCell>{t('organizer_overview_day')}</TableCell>
                <TableCell align="end">
                  {t('organizer_overview_submissions')}
                </TableCell>
              </TableRow>
            </TableHead>
            <TableBody>
              {days.map(({ day, submissions }) => (
                <TableRow key={day.getTime()}>
                  <TableCell header>{date(day)}</TableCell>
                  <TableCell
                    align="end"
                    label={t('organizer_overview_submissions')}
                  >
                    {submissions}
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        )}
      </div>
    </div>
  );
}
