import { useEffect, useRef } from 'react';
import { useTranslation } from 'react-i18next';
import { useNavigate } from 'react-router';

import { useAppDispatch } from '../../../app/store';
import type { ContestRequest } from '../../../shared/api/types';
import Page from '../../../shared/ui/Page';
import { addNotificationSuccess } from '../../notifications';
import { createContest } from '../api';
import ContestForm from '../components/ContestForm';

// Creates a contest, then goes on to add its themes.
export default function NewContest() {
  const { t } = useTranslation();
  const dispatch = useAppDispatch();
  const navigate = useNavigate();
  // An organizer who has left the page while the contest was being created
  // stays where they went.
  const mounted = useRef(false);
  useEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
    };
  }, []);

  const save = async (values: ContestRequest): Promise<void> => {
    const { data } = await createContest(values);
    dispatch(
      addNotificationSuccess(
        t('organizer_contest_created', { contest: data.title }),
      ),
    );
    // A new contest has no themes yet, so they come next.
    if (mounted.current) navigate(`/organizer/contests/${data.id}/themes`);
  };

  return (
    <Page title={t('organizer_new_contest')}>
      <ContestForm onSave={save} />
    </Page>
  );
}
