import { useEffect, useState } from 'react';
import { useTranslation } from 'react-i18next';

import { requestError } from '../../../shared/api/errors';
import fetchAll from '../../../shared/api/fetchAll';
import type { Contest } from '../../../shared/api/types';
import Button from '../../../shared/ui/Button';
import LoadingProgress from '../../../shared/ui/LoadingProgress';
import Message from '../../../shared/ui/Message';
import Page from '../../../shared/ui/Page';
import { getManagedContests } from '../api';
import ManagedContestList from '../components/ManagedContestList';

// The contests the signed-in organizer manages, and the way to a new one.
export default function OrganizerContests() {
  const { t } = useTranslation();
  const [contests, setContests] = useState<Contest[] | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    fetchAll(getManagedContests)
      .then((data) => {
        if (active) setContests(data);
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
      ) : contests === null ? (
        <LoadingProgress />
      ) : contests.length === 0 ? (
        <Message severity="info">{t('organizer_no_contests')}</Message>
      ) : (
        <ManagedContestList contests={contests} />
      )}
    </Page>
  );
}
