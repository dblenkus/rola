import { useContext } from 'react';

import { userContext } from '../components/AuthProvider';

// Whether the signed-in account may open the organizer pages: an organizer or
// a superuser. False while the account loads.
export default function useCanOrganize(): boolean {
  const { account } = useContext(userContext);
  return account !== null && (account.is_organizer || account.is_superuser);
}
