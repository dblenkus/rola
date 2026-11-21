import {
  createContext,
  useCallback,
  useEffect,
  useMemo,
  useState,
  type ReactNode,
} from 'react';

import { reportUnexpected, requestError } from '../../../shared/api/errors';
import {
  authorizationHeader,
  loadToken,
  removeStored,
  sessionChanged,
  StorageBlocked,
  type Session,
} from '../../../shared/api/token';
import type { CurrentUser } from '../../../shared/api/types';
import {
  getCurrentAccount,
  loginUser,
  logoutUser,
  type LoginPayload,
} from '../api';

// 'none' without a session; 'loading' until the API answers for the current
// session, or for an earlier session of the same account; then 'ready' or
// 'failed'.
export type AccountStatus = 'none' | 'loading' | 'ready' | 'failed';

// The API's answer for the session with the given token and email.
type AccountAnswer = { token: string; email: string } & (
  { account: CurrentUser } | { error: string }
);

interface AuthContext {
  user: Session | null;
  // The signed-in account and its roles, once the API has answered for the
  // current session. The server decides what the account may do; the app
  // uses the roles only to offer and guard pages.
  account: CurrentUser | null;
  accountStatus: AccountStatus;
  // The message to show when the account failed to load.
  accountError: string | null;
  // Asks the API again after the account failed to load.
  reloadAccount: () => void;
  login: (payload: LoginPayload) => Promise<void>;
  logout: () => void;
  isLoggedIn: () => boolean;
}

export const userContext = createContext<AuthContext>({
  user: null,
  account: null,
  accountStatus: 'none',
  accountError: null,
  reloadAccount: () => {
    throw new Error('AuthProvider is missing');
  },
  login: async () => {
    throw new Error('AuthProvider is missing');
  },
  logout: () => {
    throw new Error('AuthProvider is missing');
  },
  isLoggedIn: () => false,
});

export default function AuthProvider({ children }: { children: ReactNode }) {
  const [user, setUser] = useState(loadToken);
  // The latest answer to the account request. Nothing goes to storage, and
  // the answer is gone with the session.
  const [answer, setAnswer] = useState<AccountAnswer | null>(null);
  const [attempt, setAttempt] = useState(0);

  // Follow sessions rejected by the API and logins or logouts in other tabs.
  useEffect(() => {
    const refreshSession = () => {
      const session = loadToken();
      setUser(session);
      if (session === null) setAnswer(null);
    };
    window.addEventListener(sessionChanged, refreshSession);
    window.addEventListener('storage', refreshSession);
    return () => {
      window.removeEventListener(sessionChanged, refreshSession);
      window.removeEventListener('storage', refreshSession);
    };
  }, []);

  // One request per session and attempt, whatever else changes. An answer
  // is kept with the session it is for, and `active` drops the answer of a
  // request that a later session or attempt has replaced, even when it
  // arrives last.
  const token = user?.token ?? null;
  const email = user?.email ?? null;
  useEffect(() => {
    if (token === null || email === null) {
      return;
    }
    let active = true;
    getCurrentAccount(authorizationHeader(token))
      .then(({ data }) => {
        if (active) setAnswer({ token, email, account: data });
      })
      .catch((error: unknown) => {
        if (active) setAnswer({ token, email, error: requestError(error) });
      });
    return () => {
      active = false;
    };
  }, [token, email, attempt]);

  const reloadAccount = useCallback(() => {
    setAnswer(null);
    setAttempt((count) => count + 1);
  }, []);

  const login = useCallback(async (payload: LoginPayload) => {
    const { data } = await loginUser(payload);
    // Normalized as the backend matches accounts, so that logging in again
    // with other capitalization keeps the upload form of the same account.
    const session = { ...data, email: payload.email.trim().toLowerCase() };
    try {
      localStorage.setItem('token', JSON.stringify(session));
    } catch (error) {
      throw new StorageBlocked({ cause: error });
    }
    setUser(session);
  }, []);

  const logout = useCallback(() => {
    const session = loadToken();
    removeStored();
    setUser(null);
    setAnswer(null);
    if (session) {
      // The user is logged out whatever the API answers, so the request is
      // not awaited. If it fails, the token stays valid until it expires; the
      // API client reports a failure that no view can explain, as for any
      // request.
      logoutUser(authorizationHeader(session.token)).catch(reportUnexpected);
    }
  }, []);

  const value = useMemo(() => {
    let current = token !== null && answer?.token === token ? answer : null;
    // A new session of the same account, from another tab too, keeps the
    // account that loaded until its own answer arrives, as PrivateRoute keeps
    // its page, so an organizer page does not lose what is typed into it.
    if (
      current === null &&
      answer !== null &&
      answer.email === email &&
      'account' in answer
    ) {
      current = answer;
    }
    let accountStatus: AccountStatus = 'none';
    if (token !== null) {
      if (current === null) accountStatus = 'loading';
      else accountStatus = 'account' in current ? 'ready' : 'failed';
    }
    return {
      user,
      account:
        current !== null && 'account' in current ? current.account : null,
      accountStatus,
      accountError:
        current !== null && 'error' in current ? current.error : null,
      reloadAccount,
      login,
      logout,
      isLoggedIn: () => user !== null && Date.parse(user.expires) > Date.now(),
    };
  }, [user, token, email, answer, reloadAccount, login, logout]);

  return <userContext.Provider value={value}>{children}</userContext.Provider>;
}
