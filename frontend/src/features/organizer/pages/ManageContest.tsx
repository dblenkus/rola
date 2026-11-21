import axios from 'axios';
import { useEffect, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { Link, useParams } from 'react-router';

import NotFound from '../../../app/NotFound';
import { useAppDispatch } from '../../../app/store';
import { requestError } from '../../../shared/api/errors';
import type { Contest, PatchedContestRequest } from '../../../shared/api/types';
import LoadingProgress from '../../../shared/ui/LoadingProgress';
import Message from '../../../shared/ui/Message';
import Page from '../../../shared/ui/Page';
import TabNav from '../../../shared/ui/TabNav';
import { addNotificationSuccess } from '../../notifications';
import { getManagedContest, updateContest } from '../api';
import ContestForm from '../components/ContestForm';
import ContestStage from '../components/ContestStage';
import { contestStage } from '../stage';
import './ManageContest.css';

// One contest that the signed-in account manages, with a tab for each part
// of it that the organizer can change.
export default function ManageContest() {
  const { contestId, tab } = useParams();
  if (!contestId) {
    throw new Error('Missing contestId route parameter');
  }
  // The details, the page's one tab, are at the page's own path. A segment
  // that names no tab is a location the app does not have.
  if (tab !== undefined) return <NotFound />;
  // The key gives each contest its own state, so a route change to another
  // contest starts from loading.
  return <ContestPage key={contestId} contestId={contestId} />;
}

type Failure = { missing: true } | { missing: false; message: string };

function ContestPage({ contestId }: { contestId: string }) {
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
    return <ContestView contest={contest} onChange={setContest} />;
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
  onChange,
}: {
  contest: Contest;
  // Called with the contest as the server stored it after a change.
  onChange: (contest: Contest) => void;
}) {
  const { t } = useTranslation();
  const dispatch = useAppDispatch();
  const stage = contestStage(contest, new Date());
  const path = `/organizer/contests/${contest.id}`;

  const save = async (changes: PatchedContestRequest): Promise<void> => {
    const { data } = await updateContest(contest.id, changes);
    onChange(data);
    dispatch(
      addNotificationSuccess(
        t('organizer_contest_saved', { contest: data.title }),
      ),
    );
  };

  return (
    <Page title={contest.title} ownHeading>
      <div className="organizer-manage__head">
        <h1 className="organizer-manage__title h2">{contest.title}</h1>
        <div className="organizer-manage__meta">
          <ContestStage stage={stage} />
          <Link className="small" to={`/contest/${contest.id}/details`}>
            {t('organizer_public_page')}
          </Link>
        </div>
      </div>
      <TabNav
        label={t('organizer_tabs')}
        tabs={[{ to: path, label: t('organizer_tab_details') }]}
      />
      <div className="organizer-manage__panel">
        <ContestForm contest={contest} stage={stage} onSave={save} />
      </div>
    </Page>
  );
}
