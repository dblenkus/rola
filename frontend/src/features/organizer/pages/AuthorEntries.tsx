import axios from 'axios';
import { useEffect, useId, useState, type ReactNode } from 'react';
import { useTranslation } from 'react-i18next';
import { useLocation, useParams } from 'react-router';

import { requestError } from '../../../shared/api/errors';
import type {
  Contest,
  Submission,
  SubmissionSet,
} from '../../../shared/api/types';
import Button from '../../../shared/ui/Button';
import Icon from '../../../shared/ui/Icon';
import LoadingProgress from '../../../shared/ui/LoadingProgress';
import Message from '../../../shared/ui/Message';
import Page from '../../../shared/ui/Page';
import Table, {
  TableBody,
  TableCell,
  TableHead,
  TableRow,
} from '../../../shared/ui/Table';
import Thumbnail from '../../../shared/ui/Thumbnail';
import ThumbnailGrid from '../../../shared/ui/ThumbnailGrid';
import {
  formatDateTime,
  parseApiDate,
  type DateLanguage,
} from '../../../shared/utils/formatDate';
import {
  getAuthorSubmissionSets,
  getManagedContest,
  getSubmissionSetPayments,
} from '../api';
import { overviewPath } from '../authorPage';
import BackLink from '../components/BackLink';
import './AuthorEntries.css';

// An id as the API's paths and filters take it, which fits a 64-bit integer.
const apiId = /^[0-9]{1,18}$/;

// What an author entered in a contest that the signed-in account manages,
// read-only: their details, their submissions under each theme with the
// photographs, and their uploads with when they came and whether they are
// paid.
export default function AuthorEntries() {
  const { contestId, authorId } = useParams();
  if (!contestId) {
    throw new Error('Missing contestId route parameter');
  }
  if (!authorId) {
    throw new Error('Missing authorId route parameter');
  }
  // The key gives each author their own state, so a route change to another
  // starts from loading.
  return (
    <AuthorPage
      key={`${contestId}/${authorId}`}
      contestId={contestId}
      authorId={authorId}
    />
  );
}

// A payment of a set: paid, not paid, or no payment recorded at all.
type PaymentState = 'paid' | 'unpaid' | 'missing';

interface Upload {
  set: SubmissionSet;
  payment: PaymentState;
}

type Loading =
  | { status: 'loading' }
  | { status: 'failed'; message: string }
  // No such contest, or one that the account does not manage.
  | { status: 'no-contest' }
  // The author has no submissions in the contest.
  | { status: 'no-author'; contest: Contest }
  | { status: 'loaded'; contest: Contest; uploads: Upload[] };

async function load(contestId: string, authorId: string): Promise<Loading> {
  let contest: Contest;
  try {
    ({ data: contest } = await getManagedContest(contestId));
  } catch (error: unknown) {
    // The server answers 404 both for no such contest and for one that the
    // account does not manage.
    if (axios.isAxiosError(error) && error.response?.status === 404) {
      return { status: 'no-contest' };
    }
    throw error;
  }
  const sets = apiId.test(authorId)
    ? await getAuthorSubmissionSets(contest.id, authorId)
    : [];
  // A set whose every submission was deleted holds nothing to show.
  const entered = sets
    .filter(({ submissions }) => submissions.length > 0)
    .sort(
      (a, b) =>
        parseApiDate(a.created).getTime() - parseApiDate(b.created).getTime(),
    );
  if (entered.length === 0) return { status: 'no-author', contest };

  const payments = await getSubmissionSetPayments(entered.map(({ id }) => id));
  const paid = new Map(
    payments.map((payment) => [payment.submission_set, payment.paid]),
  );
  const uploads = entered.map((set): Upload => {
    const setPaid = paid.get(set.id);
    let payment: PaymentState = 'missing';
    if (setPaid !== undefined) payment = setPaid ? 'paid' : 'unpaid';
    return { set, payment };
  });
  return { status: 'loaded', contest, uploads };
}

function AuthorPage({
  contestId,
  authorId,
}: {
  contestId: string;
  authorId: string;
}) {
  const { t } = useTranslation();
  const { state: locationState } = useLocation();
  const [loading, setLoading] = useState<Loading>({ status: 'loading' });
  const [attempt, setAttempt] = useState(0);

  useEffect(() => {
    let active = true;
    load(contestId, authorId)
      .then((result) => {
        if (active) setLoading(result);
      })
      .catch((error: unknown) => {
        if (active)
          setLoading({ status: 'failed', message: requestError(error) });
      });
    return () => {
      active = false;
    };
  }, [contestId, authorId, attempt]);

  switch (loading.status) {
    case 'loaded':
      return (
        <Entries
          contest={loading.contest}
          uploads={loading.uploads}
          back={overviewPath(loading.contest.id, locationState)}
        />
      );
    case 'no-contest':
      return (
        <Page title={t('organizer_not_yours_title')}>
          <Message severity="error">{t('organizer_not_yours')}</Message>
        </Page>
      );
    case 'no-author':
      return (
        <Page
          title={t('organizer_author_not_found_title')}
          before={
            <BackLink to={overviewPath(loading.contest.id, locationState)}>
              {t('organizer_overview_back')}
            </BackLink>
          }
        >
          <Message severity="error">{t('organizer_author_not_found')}</Message>
        </Page>
      );
    case 'failed':
    case 'loading':
      // Until the author's name is known, the page is named generically.
      return (
        <Page title={t('organizer_author_entries')} titleHidden>
          {loading.status === 'failed' ? (
            <div className="organizer-author__failure">
              <Message severity="error">{loading.message}</Message>
              <Button
                onPress={() => {
                  setLoading({ status: 'loading' });
                  setAttempt((count) => count + 1);
                }}
              >
                {t('organizer_account_retry')}
              </Button>
            </div>
          ) : (
            <LoadingProgress />
          )}
        </Page>
      );
  }
}

function Entries({
  contest,
  uploads,
  back,
}: {
  contest: Contest;
  uploads: readonly Upload[];
  back: string;
}) {
  const { t } = useTranslation();
  const uploadsId = useId();
  const submissions = uploads.flatMap(({ set }) => set.submissions);
  const themeIds = new Set(contest.themes.map(({ id }) => id));
  const stray = submissions.find(({ theme }) => !themeIds.has(theme));
  if (stray !== undefined) {
    throw new Error(
      `The submission ${stray.id} is in theme ${stray.theme}, which the contest does not have`,
    );
  }
  const [first] = uploads;
  if (first === undefined) {
    throw new Error('An author page needs at least one upload');
  }
  const { author } = first.set;
  const name = `${author.first_name} ${author.last_name}`;
  const details = [
    { term: t('organizer_review_club'), value: author.club },
    { term: t('organizer_review_school'), value: author.school },
    { term: t('organizer_author_mentor'), value: author.mentor },
  ].filter(
    (detail): detail is { term: string; value: string } =>
      typeof detail.value === 'string' && detail.value.trim() !== '',
  );
  const photos = submissions.reduce((sum, { files }) => sum + files.length, 0);

  return (
    <Page title={name} ownHeading>
      <div className="organizer-author__head">
        <BackLink to={back}>{t('organizer_overview_back')}</BackLink>
        <h1 className="organizer-author__title h1">{name}</h1>
        {details.length > 0 && (
          <dl className="organizer-author__details small">
            {details.map(({ term, value }) => (
              <div key={term} className="organizer-author__detail">
                <dt className="organizer-author__term">{term}</dt>
                <dd className="organizer-author__value">{value}</dd>
              </div>
            ))}
          </dl>
        )}
        <p className="organizer-author__summary body">
          {t('organizer_author_summary', {
            photos: t('organizer_author_photos', { count: photos }),
            submissions: t('organizer_author_in_submissions', {
              count: submissions.length,
            }),
          })}
        </p>
      </div>

      {contest.themes.map((theme) => {
        const entries = submissions.filter(
          (submission) => submission.theme === theme.id,
        );
        if (entries.length === 0) return null;
        return (
          <ThemeSection key={theme.id} title={theme.title}>
            <ul className="organizer-author__entries">
              {entries.map((submission) => (
                <Entry key={submission.id} submission={submission} />
              ))}
            </ul>
          </ThemeSection>
        );
      })}

      <section
        className="organizer-author__section"
        aria-labelledby={uploadsId}
      >
        <SectionHead id={uploadsId}>
          {t('organizer_author_uploads')}
        </SectionHead>
        <Uploads uploads={uploads} label={t('organizer_author_uploads')} />
      </section>
    </Page>
  );
}

function ThemeSection({
  title,
  children,
}: {
  title: string;
  children: ReactNode;
}) {
  const id = useId();
  return (
    <section className="organizer-author__section" aria-labelledby={id}>
      <SectionHead id={id}>{title}</SectionHead>
      {children}
    </section>
  );
}

function Entry({ submission }: { submission: Submission }) {
  const { t } = useTranslation();
  const title = submission.title || t('organizer_author_untitled');
  const { files } = submission;
  const series = files.length > 1;
  // The photographs of a series link to different files, so each link needs
  // its own name.
  const photoAlt = (index: number): string =>
    series
      ? t('organizer_author_series_photo', {
          title,
          number: index + 1,
          count: files.length,
        })
      : title;

  return (
    <li className="organizer-author__entry">
      <div className="organizer-author__entry-text">
        <h3 className="organizer-author__entry-title h4">{title}</h3>
        {series && (
          <p className="organizer-author__series small">
            {t('organizer_author_series', { count: files.length })}
          </p>
        )}
        {submission.description && (
          <p className="organizer-author__description body">
            {submission.description}
          </p>
        )}
      </div>
      <div className="organizer-author__photos">
        <ThumbnailGrid layout="page">
          {files.map((file, index) => (
            <a
              key={file.id}
              className="organizer-author__photo"
              href={file.file}
              target="_blank"
              rel="noopener noreferrer"
            >
              <Thumbnail
                fit="contain"
                src={file.thumbnail || file.file}
                alt={photoAlt(index)}
              />
              {/* The space keeps the note a word of its own in the link's
                  name. */}{' '}
              <span className="visually-hidden">
                {t('ui_opens_in_new_tab')}
              </span>
            </a>
          ))}
        </ThumbnailGrid>
      </div>
    </li>
  );
}

function Uploads({
  uploads,
  label,
}: {
  uploads: readonly Upload[];
  label: string;
}) {
  const { t, i18n } = useTranslation();
  const language: DateLanguage = i18n.resolvedLanguage === 'sl' ? 'sl' : 'en';
  const paymentLabels: Record<PaymentState, string> = {
    paid: t('organizer_overview_paid_all'),
    unpaid: t('organizer_overview_paid_none'),
    missing: t('organizer_author_no_payment'),
  };
  return (
    <Table label={label}>
      <TableHead>
        <TableRow>
          <TableCell>{t('organizer_author_uploaded')}</TableCell>
          <TableCell align="end">{t('organizer_overview_photos')}</TableCell>
          <TableCell>{t('organizer_overview_paid')}</TableCell>
        </TableRow>
      </TableHead>
      <TableBody>
        {uploads.map(({ set, payment }) => (
          <TableRow key={set.id}>
            <TableCell header>
              {formatDateTime(parseApiDate(set.created), language)}
            </TableCell>
            <TableCell align="end" label={t('organizer_overview_photos')}>
              {set.submissions.reduce(
                (sum, { files }) => sum + files.length,
                0,
              )}
            </TableCell>
            <TableCell label={t('organizer_overview_paid')}>
              <span
                className={`organizer-author__paid organizer-author__paid--${payment}`}
              >
                {payment === 'paid' && <Icon name="check" />}
                {paymentLabels[payment]}
              </span>
            </TableCell>
          </TableRow>
        ))}
      </TableBody>
    </Table>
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
