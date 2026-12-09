import { useEffect, useState } from 'react';
import { useTranslation } from 'react-i18next';

import { requestError } from '../../../shared/api/errors';
import fetchAll from '../../../shared/api/fetchAll';
import type { Contest, ContestCounts } from '../../../shared/api/types';
import Button from '../../../shared/ui/Button';
import LoadingProgress from '../../../shared/ui/LoadingProgress';
import Message from '../../../shared/ui/Message';
import Page from '../../../shared/ui/Page';
import { getContestCounts, getManagedContests } from '../api';
import ManagedContestList from '../components/ManagedContestList';

// The contests the signed-in organizer manages, and the way to a new one.
export default function OrganizerContests() {
  const { t } = useTranslation();
  // The contests with their counts, which load together. The counts are
  // secondary: if only they fail, the list shows without them.
  const [loaded, setLoaded] = useState<{
    contests: Contest[];
    counts: ContestCounts[];
  } | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    Promise.all([
      fetchAll(getManagedContests),
      fetchAll(getContestCounts).catch((): ContestCounts[] => []),
    ])
      .then(([contests, counts]) => {
        if (active) setLoaded({ contests, counts });
      })
      .catch((error: unknown) => {
        if (active) setError(requestError(error));
      });
    return () => {
      active = false;
    };
  }, []);

  return (
    <Page
      title={t('organizer_contests_title')}
      actions={
        <Button variant="primary" icon="plus" to="/organizer/contests/new">
          {t('organizer_new_contest')}
        </Button>
      }
    >
      {error !== null ? (
        <Message severity="error">{error}</Message>
      ) : loaded === null ? (
        <LoadingProgress />
      ) : loaded.contests.length === 0 ? (
        <Message severity="info">{t('organizer_no_contests')}</Message>
      ) : (
        <ManagedContestList contests={loaded.contests} counts={loaded.counts} />
      )}
    </Page>
  );
}
