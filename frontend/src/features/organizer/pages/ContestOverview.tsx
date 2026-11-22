import axios from 'axios';
import { useEffect, useId, useState, type ReactNode } from 'react';
import { useTranslation } from 'react-i18next';
import { useParams } from 'react-router';

import { requestError } from '../../../shared/api/errors';
import type { Contest, ContestStatistics } from '../../../shared/api/types';
import Button from '../../../shared/ui/Button';
import ExternalLink from '../../../shared/ui/ExternalLink';
import LoadingProgress from '../../../shared/ui/LoadingProgress';
import Message from '../../../shared/ui/Message';
import Page from '../../../shared/ui/Page';
import {
  formatDateTime,
  parseApiDate,
  type DateLanguage,
} from '../../../shared/utils/formatDate';
import { getContestStatistics, getManagedContest } from '../api';
import BackLink from '../components/BackLink';
import ContestAuthors from '../components/ContestAuthors';
import ContestFigures from '../components/ContestFigures';
import ContestReview from '../components/ContestReview';
import ContestStage from '../components/ContestStage';
import DailyChart from '../components/DailyChart';
import JuryProgress from '../components/JuryProgress';
import { storedTexts } from '../components/TextFields';
import ThemeEntries from '../components/ThemeEntries';
import { contestDraft } from '../contestRules';
import { submissionDays } from '../dailySubmissions';
import {
  contestStage,
  entriesClose,
  keyDate,
  keyDateLabels,
  type Stage,
} from '../stage';
import './ContestOverview.css';

// A contest that the signed-in account manages, read-only: its stage, its
// entries, the jury's progress, its authors and its settings, with the way
// to edit it.
export default function ContestOverview() {
  const { contestId } = useParams();
  if (!contestId) {
    throw new Error('Missing contestId route parameter');
  }
  // The key gives each contest its own state, so a route change to another
  // contest starts from loading.
  return <OverviewPage key={contestId} contestId={contestId} />;
}

type Failure = { missing: true } | { missing: false; message: string };

function OverviewPage({ contestId }: { contestId: string }) {
  const { t } = useTranslation();
  const [contest, setContest] = useState<Contest | null>(null);
  const [failure, setFailure] = useState<Failure | null>(null);
  const [attempt, setAttempt] = useState(0);

  useEffect(() => {
    let active = true;
    getManagedContest(contestId)
      .then(({ data }) => {
        if (active) setContest(data);
      })
      .catch((error: unknown) => {
        if (!active) return;
        // The server answers 404 both for no such contest and for one that
        // the account does not manage.
        setFailure(
          axios.isAxiosError(error) && error.response?.status === 404
            ? { missing: true }
            : { missing: false, message: requestError(error) },
        );
      });
    return () => {
      active = false;
    };
  }, [contestId, attempt]);

  if (contest) return <Overview contest={contest} />;
  if (failure?.missing) {
    return (
      <Page title={t('organizer_not_yours_title')}>
        <Message severity="error">{t('organizer_not_yours')}</Message>
      </Page>
    );
  }
  // Until the contest's title is known, the page is named generically.
  return (
    <Page title={t('organizer_contest_overview')} titleHidden>
      {failure ? (
        <Retry
          message={failure.message}
          onRetry={() => {
            setFailure(null);
            setAttempt((count) => count + 1);
          }}
        />
      ) : (
        <LoadingProgress />
      )}
    </Page>
  );
}

function Retry({ message, onRetry }: { message: string; onRetry: () => void }) {
  const { t } = useTranslation();
  return (
    <div className="organizer-overview__failure">
      <Message severity="error">{message}</Message>
      <Button onPress={onRetry}>{t('organizer_account_retry')}</Button>
    </div>
  );
}

function Overview({ contest }: { contest: Contest }) {
  const { t, i18n } = useTranslation();
  const language: DateLanguage = i18n.resolvedLanguage === 'sl' ? 'sl' : 'en';
  const now = new Date();
  const stage = contestStage(contest, now);
  const authorsId = useId();
  const settingsId = useId();

  return (
    <Page title={contest.title} ownHeading>
      <div className="organizer-overview__head">
        <div className="organizer-overview__back">
          <BackLink to="/organizer/contests">
            {t('organizer_contests_back')}
          </BackLink>
        </div>
        <h1 className="organizer-overview__title h1">{contest.title}</h1>
        <div className="organizer-overview__meta">
          <ContestStage stage={stage} />
          <p className="organizer-overview__key-date small">
            {t(keyDateLabels[stage])}{' '}
            <span className="organizer-overview__key-date-value">
              {formatDateTime(keyDate(contest, stage), language)}
            </span>
          </p>
        </div>
        <div className="organizer-overview__actions">
          <ExternalLink
            className="small"
            href={`/contest/${contest.id}/details`}
          >
            {t('organizer_public_page')}
          </ExternalLink>
          <Button
            variant="primary"
            to={`/organizer/contests/${contest.id}/edit`}
          >
            {t('organizer_edit_contest')}
          </Button>
        </div>
      </div>

      <Statistics contest={contest} stage={stage} now={now} />

      <section
        className="organizer-overview__section"
        aria-labelledby={authorsId}
      >
        <SectionHead id={authorsId}>
          {t('organizer_overview_authors')}
        </SectionHead>
        <ContestAuthors
          contestId={contest.id}
          themes={contest.themes}
          label={t('organizer_overview_authors')}
        />
      </section>

      <section
        className="organizer-overview__section"
        aria-labelledby={settingsId}
      >
        <SectionHead id={settingsId}>
          {t('organizer_overview_settings')}
        </SectionHead>
        <div className="organizer-overview__settings">
          <ContestReview
            contest={contestDraft(contest)}
            themes={contest.themes}
            texts={storedTexts(contest)}
          />
        </div>
      </section>
    </Page>
  );
}

// The sections that the contest's statistics fill: the key figures, the
// entries per theme, the jury and the submissions per day.
function Statistics({
  contest,
  stage,
  now,
}: {
  contest: Contest;
  stage: Stage;
  now: Date;
}) {
  const { t, i18n } = useTranslation();
  const language: DateLanguage = i18n.resolvedLanguage === 'sl' ? 'sl' : 'en';
  const [statistics, setStatistics] = useState<ContestStatistics | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [attempt, setAttempt] = useState(0);
  const figuresId = useId();
  const themesId = useId();
  const juryId = useId();
  const dailyId = useId();

  useEffect(() => {
    let active = true;
    getContestStatistics(contest.id)
      .then(({ data }) => {
        if (active) setStatistics(data);
      })
      .catch((error: unknown) => {
        if (active) setError(requestError(error));
      });
    return () => {
      active = false;
    };
  }, [contest.id, attempt]);

  if (error !== null) {
    return (
      <div className="organizer-overview__section">
        <Retry
          message={error}
          onRetry={() => {
            setError(null);
            setAttempt((count) => count + 1);
          }}
        />
      </div>
    );
  }
  if (statistics === null) {
    return (
      <div className="organizer-overview__section">
        <LoadingProgress />
      </div>
    );
  }

  const closes = entriesClose(contest);
  const start = parseApiDate(contest.start_date);
  const days =
    stage === 'upcoming'
      ? []
      : submissionDays(
          statistics.daily,
          start,
          now.getTime() < closes.getTime() ? now : closes,
        );

  return (
    <>
      <section
        className="organizer-overview__figures"
        aria-labelledby={figuresId}
      >
        <h2 id={figuresId} className="visually-hidden">
          {t('organizer_overview_figures')}
        </h2>
        <ContestFigures totals={statistics.totals} />
      </section>

      <div className="organizer-overview__grid">
        {/* With one theme its entries are the key figures already. */}
        {statistics.themes.length > 1 && (
          <section
            className="organizer-overview__section organizer-overview__themes"
            aria-labelledby={themesId}
          >
            <SectionHead id={themesId}>
              {t('organizer_overview_themes')}
            </SectionHead>
            <ThemeEntries
              statistics={statistics}
              label={t('organizer_overview_themes')}
            />
          </section>
        )}

        <section
          className="organizer-overview__section organizer-overview__jury"
          aria-labelledby={juryId}
        >
          <SectionHead id={juryId}>{t('organizer_overview_jury')}</SectionHead>
          <JuryProgress jury={statistics.jury} stage={stage} closes={closes} />
        </section>

        <section
          className="organizer-overview__section organizer-overview__daily"
          aria-labelledby={dailyId}
        >
          <SectionHead id={dailyId}>
            {t('organizer_overview_daily')}
          </SectionHead>
          {stage === 'upcoming' ? (
            <p className="organizer-overview__note body">
              {t('organizer_overview_daily_not_open', {
                date: formatDateTime(start, language),
              })}
            </p>
          ) : statistics.totals.submissions === 0 ? (
            <p className="organizer-overview__note body">
              {t('organizer_overview_no_submissions')}
            </p>
          ) : (
            <div className="organizer-overview__chart">
              <DailyChart days={days} />
            </div>
          )}
        </section>
      </div>
    </>
  );
}

function SectionHead({ id, children }: { id: string; children: ReactNode }) {
  return (
    <div className="rl-section-head">
      <h2 id={id} className="rl-section-head__title h3">
        {children}
      </h2>
    </div>
  );
}
