import { useContext, type ReactNode } from 'react';
import { useTranslation } from 'react-i18next';

import Button from '../../../shared/ui/Button';
import LoadingProgress from '../../../shared/ui/LoadingProgress';
import Message from '../../../shared/ui/Message';
import Page from '../../../shared/ui/Page';
import useCanOrganize from '../hooks/useCanOrganize';
import { userContext } from './AuthProvider';
import './OrganizerRoute.css';

// Shows its pages to organizers and superusers only. It sits inside
// PrivateRoute, so there is always a session. The server still refuses
// every request the account may not make.
export default function OrganizerRoute({ children }: { children: ReactNode }) {
  const { t } = useTranslation();
  const { accountStatus, accountError, reloadAccount } =
    useContext(userContext);
  const canOrganize = useCanOrganize();
  if (accountStatus === 'none') {
    throw new Error('OrganizerRoute needs a session; wrap it in PrivateRoute');
  }
  if (accountStatus === 'loading') {
    return <LoadingProgress />;
  }
  if (accountStatus === 'failed') {
    return (
      <Page title={t('organizer_section')}>
        <Message severity="error">{accountError}</Message>
        <div className="auth-organizer-retry">
          <Button variant="primary" onPress={reloadAccount}>
            {t('organizer_account_retry')}
          </Button>
        </div>
      </Page>
    );
  }
  if (!canOrganize) {
    return (
      <Page title={t('organizer_not_allowed_title')}>
        <p className="body">{t('organizer_not_allowed')}</p>
      </Page>
    );
  }
  return children;
}
