import axios from 'axios';
import { useEffect, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { useParams } from 'react-router';

import NotFound from '../../../app/NotFound';
import { useAppDispatch } from '../../../app/store';
import { requestError } from '../../../shared/api/errors';
import type { Contest, PatchedContestRequest } from '../../../shared/api/types';
import ExternalLink from '../../../shared/ui/ExternalLink';
import LoadingProgress from '../../../shared/ui/LoadingProgress';
import Message from '../../../shared/ui/Message';
import Page from '../../../shared/ui/Page';
import TabNav from '../../../shared/ui/TabNav';
import { addNotificationSuccess } from '../../notifications';
import { getManagedContest, updateContest } from '../api';
import ContestForm from '../components/ContestForm';
import ContestStage from '../components/ContestStage';
import ContestTexts from '../components/ContestTexts';
import ContestThemes from '../components/ContestThemes';
import { contestStage } from '../stage';
import './ManageContest.css';

// The page's tabs: the details at the page's own path, every other tab at
// the segment of its name.
type Tab = 'details' | 'themes' | 'texts';

function tabOf(segment: string | undefined): Tab | null {
  if (segment === undefined) return 'details';
  if (segment === 'themes' || segment === 'texts') return segment;
  return null;
}

// One contest that the signed-in account manages, with a tab for each part
// of it that the organizer can change.
export default function ManageContest() {
  const { contestId, tab: segment } = useParams();
  if (!contestId) {
    throw new Error('Missing contestId route parameter');
  }
  const tab = tabOf(segment);
  // A segment that names no tab is a location the app does not have.
  if (tab === null) return <NotFound />;
  // The key gives each contest its own state, so a route change to another
  // contest starts from loading, and a change of tab keeps the contest.
  return <ContestPage key={contestId} contestId={contestId} tab={tab} />;
}

type Failure = { missing: true } | { missing: false; message: string };

function ContestPage({ contestId, tab }: { contestId: string; tab: Tab }) {
  const { t } = useTranslation();
  const [contest, setContest] = useState<Contest | null>(null);
  const [failure, setFailure] = useState<Failure | null>(null);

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
  }, [contestId]);

  if (contest) {
    const change = (update: (current: Contest) => Contest): void =>
      setContest((current) => {
        if (current === null) {
          throw new Error('A contest changed before it was loaded');
        }
        return update(current);
      });
    return <ContestView contest={contest} tab={tab} onChange={change} />;
  }
  if (failure?.missing) {
    return (
      <Page title={t('organizer_not_yours_title')}>
        <Message severity="error">{t('organizer_not_yours')}</Message>
      </Page>
    );
  }
  // Until the contest's title is known, the page is named generically.
  return (
    <Page title={t('organizer_manage_contest')} titleHidden>
      {failure ? (
        <Message severity="error">{failure.message}</Message>
      ) : (
        <LoadingProgress />
      )}
    </Page>
  );
}

function ContestView({
  contest,
  tab,
  onChange,
}: {
  contest: Contest;
  tab: Tab;
  // Called with a change that makes the contest what the server stored.
  onChange: (change: (contest: Contest) => Contest) => void;
}) {
  const { t } = useTranslation();
  const dispatch = useAppDispatch();
  const stage = contestStage(contest, new Date());
  const path = `/organizer/contests/${contest.id}`;

  // Resolves with the contest as the server stored it.
  const save = async (changes: PatchedContestRequest): Promise<Contest> => {
    const { data } = await updateContest(contest.id, changes);
    onChange(() => data);
    dispatch(
      addNotificationSuccess(
        t('organizer_contest_saved', { contest: data.title }),
      ),
    );
    return data;
  };

  return (
    <Page title={contest.title} ownHeading>
      <div className="organizer-manage__head">
        <h1 className="organizer-manage__title h2">{contest.title}</h1>
        <div className="organizer-manage__meta">
          <ContestStage stage={stage} />
          <ExternalLink
            className="small"
            href={`/contest/${contest.id}/details`}
          >
            {t('organizer_public_page')}
          </ExternalLink>
        </div>
      </div>
      <TabNav
        label={t('organizer_tabs')}
        tabs={[
          { to: path, label: t('organizer_tab_details') },
          { to: `${path}/themes`, label: t('organizer_tab_themes') },
          { to: `${path}/texts`, label: t('organizer_tab_texts') },
        ]}
      />
      <div className="organizer-manage__panel">
        {tab === 'details' && (
          <ContestForm
            contest={contest}
            stage={stage}
            onSave={async (changes) => {
              await save(changes);
            }}
          />
        )}
        {tab === 'themes' && (
          <ContestThemes contest={contest} stage={stage} onSave={save} />
        )}
        {tab === 'texts' && <ContestTexts contest={contest} onSave={save} />}
      </div>
    </Page>
  );
}
