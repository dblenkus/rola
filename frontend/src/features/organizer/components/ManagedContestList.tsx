import { useId } from 'react';
import { useTranslation } from 'react-i18next';
import { Link } from 'react-router';

import type { Contest } from '../../../shared/api/types';
import Strip from '../../../shared/ui/Strip';
import {
  formatDate,
  formatTime,
  parseApiDate,
  type DateLanguage,
} from '../../../shared/utils/formatDate';
import { contestStage, stages, type Stage } from '../stage';
import './ManagedContestList.css';

interface ManagedContest {
  contest: Contest;
  stage: Stage;
  // The next date that matters in the stage, or for a published contest
  // the day its results came out.
  keyDate: Date;
}

const keyDateLabels: Record<Stage, string> = {
  upcoming: 'organizer_key_date_upcoming',
  open: 'organizer_key_date_open',
  judging: 'organizer_key_date_judging',
  published: 'organizer_key_date_published',
};

function managed(contest: Contest, now: Date): ManagedContest {
  const stage = contestStage(contest, now);
  const publish = parseApiDate(contest.publish_date);
  if (stage === 'upcoming') {
    return { contest, stage, keyDate: parseApiDate(contest.start_date) };
  }
  if (stage === 'open') {
    // Entries close at the end date, or when the results come out first.
    const end = parseApiDate(contest.end_date);
    return {
      contest,
      stage,
      keyDate: end.getTime() < publish.getTime() ? end : publish,
    };
  }
  return { contest, stage, keyDate: publish };
}

// The contests an organizer manages, after the design system's ContestRow:
// the contests still to come, open or in judging first, the soonest key date
// first; then, under "Past contests", those with published results, the
// latest first.
export default function ManagedContestList({
  contests,
}: {
  contests: Contest[];
}) {
  const { t } = useTranslation();
  const pastId = useId();
  const now = new Date();
  const rows = contests.map((contest) => managed(contest, now));
  const current = rows
    .filter(({ stage }) => stage !== 'published')
    .sort((a, b) => a.keyDate.getTime() - b.keyDate.getTime());
  const past = rows
    .filter(({ stage }) => stage === 'published')
    .sort((a, b) => b.keyDate.getTime() - a.keyDate.getTime());

  return (
    <div className="rl-contest-list organizer-contest-list">
      {current.length > 0 && (
        <ul className="organizer-contest-list__rows">
          {current.map((row) => (
            <ManagedContestRow key={row.contest.id} row={row} level={2} />
          ))}
        </ul>
      )}
      {past.length > 0 && (
        <>
          <div className="rl-contest-list__section">
            <h2 id={pastId} className="rl-contest-list__section-label label">
              {t('organizer_past_contests')}
            </h2>
          </div>
          <ul className="organizer-contest-list__rows" aria-labelledby={pastId}>
            {past.map((row) => (
              <ManagedContestRow key={row.contest.id} row={row} level={3} />
            ))}
          </ul>
        </>
      )}
    </div>
  );
}

function ManagedContestRow({
  row: { contest, stage, keyDate },
  level,
}: {
  row: ManagedContest;
  // Past contests sit under their section's heading.
  level: 2 | 3;
}) {
  const { t, i18n } = useTranslation();
  // The supported languages are 'sl' and 'en', which is also the fallback.
  const language: DateLanguage = i18n.resolvedLanguage === 'sl' ? 'sl' : 'en';
  const Heading = level === 2 ? 'h2' : 'h3';
  const step = stages.indexOf(stage) + 1;
  const themes = contest.themes.length;

  return (
    <li className="rl-contest-row organizer-contest-row">
      <Heading className="organizer-contest-row__title h3">
        <Link
          className="rl-contest-row__name"
          to={`/organizer/contests/${contest.id}`}
        >
          {contest.title}
        </Link>
      </Heading>
      <div className="organizer-contest-row__stage">
        <p className="rl-contest-row__stage-name small">
          {t(`organizer_stage_${stage}`)}
        </p>
        {/* The stage's name says what the strip and the step show. */}
        <div className="rl-contest-row__stage" aria-hidden="true">
          <Strip segments={stages.length} filled={step} decorative />
          <span className="rl-contest-row__step mono-caption">
            {step} / {stages.length}
          </span>
        </div>
      </div>
      <p
        className={
          themes === 0
            ? 'organizer-contest-row__facts rl-contest-row__fact--muted'
            : 'organizer-contest-row__facts rl-contest-row__fact body-dense'
        }
      >
        {themes === 0
          ? t('organizer_no_themes')
          : t('organizer_theme_count', { count: themes })}
      </p>
      <p className="rl-contest-row__date organizer-contest-row__date">
        <span className="rl-contest-row__date-label caption">
          {t(keyDateLabels[stage])}
        </span>{' '}
        <span className="rl-contest-row__date-value body">
          {formatDate(keyDate, language)}
        </span>{' '}
        <span className="rl-contest-row__date-note small">
          {formatTime(keyDate)}
        </span>
      </p>
    </li>
  );
}
