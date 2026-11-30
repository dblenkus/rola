import {
  createContext,
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
  type ReactNode,
} from 'react';

import {
  languageChoice,
  legacyLanguage,
  loadLanguageChoice,
  shownLanguage,
  storeLanguage,
  type Language,
} from '../../../app/i18n/languageChoice';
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
  updateCurrentUser,
  type LoginPayload,
} from '../api';

// 'none' without a session; 'loading' until the API answers for the current
// session, or for an earlier session of the same account; then 'ready' or
// 'failed'.
export type AccountStatus = 'none' | 'loading' | 'ready' | 'failed';

// The API's answer for the session with the given token and email. An
// account comes with the language choice stored in this browser when its
// request was sent.
type AccountAnswer = { token: string; email: string } & (
  | { account: CurrentUser; choiceWhenSent: Language | undefined }
  | { error: string }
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
  // Saves the interface language to the signed-in account.
  saveLanguage: (language: Language) => void;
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
  saveLanguage: () => {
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

// The email of the account whose language a click changed in this browser
// before the API confirmed the save. The next load of that account saves the
// stored choice again instead of taking the account's older language.
const unsavedLanguageKey = 'rola.language.unsaved';

function loadUnsavedLanguage(): string | null {
  try {
    return localStorage.getItem(unsavedLanguageKey);
  } catch {
    return null;
  }
}

// Blocked storage keeps no mark, and the stored choice is lost with it.
function markUnsavedLanguage(email: string | null): void {
  try {
    if (email === null) localStorage.removeItem(unsavedLanguageKey);
    else localStorage.setItem(unsavedLanguageKey, email);
  } catch {
    // Nothing to keep.
  }
}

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
    const choiceWhenSent = loadLanguageChoice();
    getCurrentAccount(authorizationHeader(token))
      .then(({ data }) => {
        if (active) setAnswer({ token, email, account: data, choiceWhenSent });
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

  // The session that saved a language to the account. Its account answers
  // no longer change the language: the save is newer than any of them,
  // including one that a request sent before it brings afterwards.
  const languageSavedBy = useRef<string | null>(null);

  // The answer replaces the account of the session that sent it, as the next
  // answer has it. Until the save is confirmed, the account is marked, so a
  // failed save is tried again when the account next loads; the API client
  // reports a failure that no view can explain.
  const saveLanguage = useCallback((language: Language) => {
    const session = loadToken();
    if (session === null) return;
    const { token: sent, email: account } = session;
    languageSavedBy.current = sent;
    const choiceWhenSent = loadLanguageChoice();
    markUnsavedLanguage(account);
    updateCurrentUser(authorizationHeader(sent), { language })
      .then(({ data }) => {
        // A later click that is still being saved keeps the mark.
        if (
          loadUnsavedLanguage() === account &&
          loadLanguageChoice() === data.language
        ) {
          markUnsavedLanguage(null);
        }
        setAnswer((current) =>
          current !== null && current.token === sent && 'account' in current
            ? { ...current, account: data, choiceWhenSent }
            : current,
        );
      })
      .catch(reportUnexpected);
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

  // The answer for the current session.
  const current = useMemo(() => {
    const own = token !== null && answer?.token === token ? answer : null;
    // A new session of the same account, from another tab too, keeps the
    // account that loaded until its own answer arrives, as PrivateRoute keeps
    // its page, so an organizer page does not lose what is typed into it.
    if (
      own === null &&
      answer !== null &&
      answer.email === email &&
      'account' in answer
    ) {
      return answer;
    }
    return own;
  }, [token, email, answer]);

  const value = useMemo(() => {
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
      saveLanguage,
      login,
      logout,
      isLoggedIn: () => user !== null && Date.parse(user.expires) > Date.now(),
    };
  }, [user, token, current, reloadAccount, saveLanguage, login, logout]);

  // The account's language wins over the browser's, and over a choice made
  // while signed out, once the account loads after a login or a reload. It
  // is stored too, so the interface keeps it when the browser's languages
  // change. An account without a language gets the language chosen in this
  // browser, now or by an earlier version, else the one the interface shows;
  // an account whose click was not saved gets that click.
  // A choice stored since the answer's request was sent, by a click in this
  // or another tab, is newer than the answer, which then changes nothing.
  useEffect(() => {
    if (current === null || !('account' in current)) return;
    if (languageSavedBy.current === token) return;
    if (loadLanguageChoice() !== current.choiceWhenSent) return;
    const { account } = current;
    const unsaved = loadUnsavedLanguage();
    const unsavedChoice =
      unsaved === current.email ? loadLanguageChoice() : undefined;
    // Another account's language replaces the unsaved choice, and an account
    // that has the choice already needs no save.
    if (
      unsaved !== null &&
      (unsavedChoice === undefined || unsavedChoice === account.language)
    ) {
      markUnsavedLanguage(null);
    }
    if (account.language === null) {
      // A choice made in this version, else one made before it.
      const language = languageChoice() ?? legacyLanguage() ?? shownLanguage();
      storeLanguage(language);
      saveLanguage(language);
    } else if (
      unsavedChoice !== undefined &&
      unsavedChoice !== account.language
    ) {
      saveLanguage(unsavedChoice);
    } else if (
      account.language !== languageChoice() ||
      account.language !== shownLanguage()
    ) {
      storeLanguage(account.language);
    }
  }, [current, token, saveLanguage]);

  return <userContext.Provider value={value}>{children}</userContext.Provider>;
}
