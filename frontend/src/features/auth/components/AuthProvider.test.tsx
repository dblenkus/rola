import { useContext } from 'react';
import { act, render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter, Route, Routes, useLocation } from 'react-router';
import {
  afterEach,
  beforeEach,
  describe,
  expect,
  it,
  onTestFinished,
  vi,
} from 'vitest';
import type { InternalAxiosRequestConfig } from 'axios';
import i18n, { startLanguage } from '../../../app/i18n/config';
import {
  followLanguageChoice,
  isLanguage,
  storeLanguage,
} from '../../../app/i18n/languageChoice';
import { onUnexpectedFailure } from '../../../shared/api/client';
import { loadToken } from '../../../shared/api/token';
import type { CurrentUser } from '../../../shared/api/types';
import {
  blockStorage,
  httpError,
  networkError,
  serveApi,
  withStatus,
} from '../../../test/api';
import { account } from '../../../test/fixtures';
import AuthProvider, { userContext } from './AuthProvider';
import PrivateRoute from './PrivateRoute';

const token = { token: 'example-token', expires: '2999-01-01T00:00:00Z' };
const session = { ...token, email: 'user@example.com' };

beforeEach(() => {
  localStorage.clear();
});

afterEach(() => {
  vi.restoreAllMocks();
  localStorage.clear();
  // No language choice, and jsdom's English again.
  followLanguageChoice(undefined);
});

function Session() {
  const auth = useContext(userContext);
  return (
    <>
      <span>{auth.isLoggedIn() ? 'Signed in' : 'Signed out'}</span>
      <button
        onClick={() =>
          auth.login({ email: ' User@Example.com', password: 'example' })
        }
      >
        Log in
      </button>
      <button onClick={auth.logout}>Log out</button>
    </>
  );
}

function Destination() {
  const location = useLocation();
  return <p>{location.state?.from?.pathname}</p>;
}

describe('authentication flows', () => {
  it('stores a login and clears it on logout', async () => {
    serveApi({
      'POST /tokens': () => withStatus(201, token),
      'DELETE /tokens/current': () => withStatus(204, ''),
    });
    const user = userEvent.setup();
    render(
      <AuthProvider>
        <Session />
      </AuthProvider>,
    );
    await user.click(screen.getByRole('button', { name: 'Log in' }));
    expect(await screen.findByText('Signed in')).toBeInTheDocument();
    expect(JSON.parse(localStorage.getItem('token') ?? 'null')).toEqual(
      session,
    );
    await user.click(screen.getByRole('button', { name: 'Log out' }));
    expect(screen.getByText('Signed out')).toBeInTheDocument();
    expect(localStorage.getItem('token')).toBeNull();
  });

  it('signs out when a request finds the session expired', () => {
    const now = Date.now();
    localStorage.setItem(
      'token',
      JSON.stringify({
        token: 'expiring',
        expires: new Date(now + 60_000).toISOString(),
        email: 'user@example.com',
      }),
    );
    render(
      <AuthProvider>
        <Session />
      </AuthProvider>,
    );
    expect(screen.getByText('Signed in')).toBeInTheDocument();
    vi.spyOn(Date, 'now').mockReturnValue(now + 120_000);
    // The API client reads the session before every request.
    act(() => {
      loadToken();
    });
    expect(screen.getByText('Signed out')).toBeInTheDocument();
  });

  it('logs out after site storage is blocked during a session', async () => {
    localStorage.setItem('token', JSON.stringify(session));
    const user = userEvent.setup();
    render(
      <AuthProvider>
        <Session />
      </AuthProvider>,
    );
    expect(screen.getByText('Signed in')).toBeInTheDocument();
    blockStorage();
    await user.click(screen.getByRole('button', { name: 'Log out' }));
    expect(screen.getByText('Signed out')).toBeInTheDocument();
  });

  it('asks the API to expire the session after clearing it', async () => {
    localStorage.setItem('token', JSON.stringify(session));
    const requests: unknown[] = [];
    const adapter = serveApi({
      // Never answered: logging out does not wait for the API.
      'DELETE /tokens/current': (config) => {
        requests.push({
          authorization: config.headers.get('Authorization'),
          body: config.data,
          stored: localStorage.getItem('token'),
        });
        return new Promise(() => {});
      },
    });
    const user = userEvent.setup();
    render(
      <AuthProvider>
        <Session />
      </AuthProvider>,
    );
    await user.click(screen.getByRole('button', { name: 'Log out' }));
    expect(screen.getByText('Signed out')).toBeInTheDocument();
    expect(requests).toEqual([
      {
        authorization: 'Bearer example-token',
        body: undefined,
        stored: null,
      },
    ]);
    expect(
      adapter.mock.calls.map(([config]) => `${config.method} ${config.url}`),
    ).toEqual(['get /users/current', 'delete /tokens/current']);
  });

  it.each([
    ['no session', null, () => {}],
    [
      'an expired session',
      session,
      () => {
        vi.spyOn(Date, 'now').mockReturnValue(Date.parse(session.expires));
      },
    ],
    [
      'an unreadable session',
      session,
      () => localStorage.setItem('token', '{'),
    ],
    ['blocked storage', session, blockStorage],
  ])('sends no logout request with %s', async (_name, stored, change) => {
    if (stored) {
      localStorage.setItem('token', JSON.stringify(stored));
    }
    const adapter = serveApi({});
    const user = userEvent.setup();
    render(
      <AuthProvider>
        <Session />
      </AuthProvider>,
    );
    change();
    await user.click(screen.getByRole('button', { name: 'Log out' }));
    expect(screen.getByText('Signed out')).toBeInTheDocument();
    // A session that was valid when the app started has asked for its
    // account; nothing else is sent.
    expect(
      adapter.mock.calls.filter(([config]) => config.url !== '/users/current'),
    ).toEqual([]);
  });

  it('follows a logout in another tab', () => {
    localStorage.setItem('token', JSON.stringify(session));
    render(
      <AuthProvider>
        <Session />
      </AuthProvider>,
    );
    expect(screen.getByText('Signed in')).toBeInTheDocument();
    localStorage.removeItem('token');
    act(() => {
      window.dispatchEvent(new StorageEvent('storage', { key: 'token' }));
    });
    expect(screen.getByText('Signed out')).toBeInTheDocument();
  });

  it('preserves the requested path when redirecting to login', () => {
    render(
      <AuthProvider>
        <MemoryRouter initialEntries={['/contest/1/upload']}>
          <Routes>
            <Route
              path="/contest/:id/upload"
              element={
                <PrivateRoute>
                  <p>Private content</p>
                </PrivateRoute>
              }
            />
            <Route path="/login" element={<Destination />} />
          </Routes>
        </MemoryRouter>
      </AuthProvider>,
    );
    expect(screen.getByText('/contest/1/upload')).toBeInTheDocument();
    expect(screen.queryByText('Private content')).not.toBeInTheDocument();
  });
});

// What the provider holds about the signed-in account.
function Account() {
  const { account, accountStatus, accountError } = useContext(userContext);
  return (
    <>
      <p>Status: {accountStatus}</p>
      {account && (
        <p>
          Account: {account.email}
          {account.is_organizer && ', organizer'}
        </p>
      )}
      {accountError && <p>Error: {accountError}</p>}
    </>
  );
}

function renderAccount() {
  render(
    <AuthProvider>
      <Session />
      <Account />
    </AuthProvider>,
  );
}

// Signs another account in from another tab.
function signInElsewhere(token: string, email: string) {
  localStorage.setItem(
    'token',
    JSON.stringify({ token, expires: '2999-01-01T00:00:00Z', email }),
  );
  act(() => {
    window.dispatchEvent(new StorageEvent('storage', { key: 'token' }));
  });
}

// Holds each account request until the test answers it, with the account
// that the request's token names.
function heldAccounts(accounts: Record<string, CurrentUser>) {
  const held: { authorization: unknown; answer: () => void }[] = [];
  // Answers the request with the given number, once it has been sent.
  const answer = async (index: number) => {
    const request = await vi.waitFor(() => {
      const request = held[index];
      if (!request) throw new Error(`Account request ${index} was not sent`);
      return request;
    });
    await act(async () => request.answer());
  };
  serveApi({
    'POST /tokens': () => withStatus(201, token),
    'DELETE /tokens/current': () => withStatus(204, ''),
    'GET /users/current': (config: InternalAxiosRequestConfig) =>
      new Promise((resolve) => {
        const authorization = config.headers.get('Authorization');
        held.push({
          authorization,
          answer: () => resolve(accounts[String(authorization)]),
        });
      }),
  });
  return { held, answer };
}

describe('the signed-in account', () => {
  it('has none without a session', () => {
    const adapter = serveApi({});
    renderAccount();
    expect(screen.getByText('Status: none')).toBeInTheDocument();
    expect(adapter).not.toHaveBeenCalled();
  });

  it('loads the account of a login', async () => {
    const { held, answer } = heldAccounts({
      'Bearer example-token': account({
        email: 'user@example.com',
        is_organizer: true,
      }),
    });
    const user = userEvent.setup();
    renderAccount();
    expect(screen.getByText('Status: none')).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Log in' }));
    expect(await screen.findByText('Status: loading')).toBeInTheDocument();
    await answer(0);
    expect(held.map(({ authorization }) => authorization)).toEqual([
      'Bearer example-token',
    ]);
    expect(screen.getByText('Status: ready')).toBeInTheDocument();
    expect(
      screen.getByText('Account: user@example.com, organizer'),
    ).toBeInTheDocument();
  });

  it('loads the account of a session opened in another tab', async () => {
    localStorage.setItem('token', JSON.stringify(session));
    const { held, answer } = heldAccounts({
      'Bearer example-token': account({ email: 'user@example.com' }),
      'Bearer other-token': account({ email: 'other@example.com' }),
    });
    renderAccount();
    await answer(0);
    expect(screen.getByText('Account: user@example.com')).toBeInTheDocument();

    signInElsewhere('other-token', 'other@example.com');
    expect(screen.getByText('Status: loading')).toBeInTheDocument();
    expect(screen.queryByText(/^Account:/)).not.toBeInTheDocument();
    await answer(1);
    expect(screen.getByText('Account: other@example.com')).toBeInTheDocument();
    expect(held.map(({ authorization }) => authorization)).toEqual([
      'Bearer example-token',
      'Bearer other-token',
    ]);
  });

  it('asks once per session', async () => {
    localStorage.setItem('token', JSON.stringify(session));
    const { held, answer } = heldAccounts({
      'Bearer example-token': account({ email: 'user@example.com' }),
    });
    renderAccount();
    await answer(0);
    // Another tab changes something other than the session.
    act(() => {
      window.dispatchEvent(
        new StorageEvent('storage', { key: 'rola.appearance' }),
      );
    });
    expect(screen.getByText('Status: ready')).toBeInTheDocument();
    expect(held).toHaveLength(1);
  });

  it('clears the account on logout', async () => {
    localStorage.setItem('token', JSON.stringify(session));
    const { answer } = heldAccounts({
      'Bearer example-token': account({ email: 'user@example.com' }),
    });
    const user = userEvent.setup();
    renderAccount();
    await answer(0);
    expect(screen.getByText('Account: user@example.com')).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Log out' }));
    expect(screen.getByText('Status: none')).toBeInTheDocument();
    expect(screen.queryByText(/^Account:/)).not.toBeInTheDocument();
  });

  it('keeps the account while a new session of it loads', async () => {
    localStorage.setItem('token', JSON.stringify(session));
    const { held, answer } = heldAccounts({
      'Bearer example-token': account({ email: 'user@example.com' }),
      'Bearer again-token': account({
        email: 'user@example.com',
        is_organizer: true,
      }),
    });
    renderAccount();
    await answer(0);
    signInElsewhere('again-token', 'user@example.com');
    expect(screen.getByText('Status: ready')).toBeInTheDocument();
    expect(screen.getByText('Account: user@example.com')).toBeInTheDocument();
    await answer(1);
    expect(
      screen.getByText('Account: user@example.com, organizer'),
    ).toBeInTheDocument();
    expect(held.map(({ authorization }) => authorization)).toEqual([
      'Bearer example-token',
      'Bearer again-token',
    ]);
  });

  it('loads the account afresh after a logout', async () => {
    localStorage.setItem('token', JSON.stringify(session));
    const { held, answer } = heldAccounts({
      'Bearer example-token': account({ email: 'user@example.com' }),
    });
    const user = userEvent.setup();
    renderAccount();
    await answer(0);
    await user.click(screen.getByRole('button', { name: 'Log out' }));
    await user.click(screen.getByRole('button', { name: 'Log in' }));
    expect(await screen.findByText('Status: loading')).toBeInTheDocument();
    expect(screen.queryByText(/^Account:/)).not.toBeInTheDocument();
    await answer(1);
    expect(screen.getByText('Status: ready')).toBeInTheDocument();
    expect(held).toHaveLength(2);
  });

  it('follows a logout in another tab and a login there', async () => {
    localStorage.setItem('token', JSON.stringify(session));
    const { answer } = heldAccounts({
      'Bearer example-token': account({ email: 'user@example.com' }),
      'Bearer again-token': account({ email: 'user@example.com' }),
    });
    renderAccount();
    await answer(0);
    localStorage.removeItem('token');
    act(() => {
      window.dispatchEvent(new StorageEvent('storage', { key: 'token' }));
    });
    expect(screen.getByText('Status: none')).toBeInTheDocument();
    signInElsewhere('again-token', 'user@example.com');
    expect(screen.getByText('Status: loading')).toBeInTheDocument();
    await answer(1);
    expect(screen.getByText('Status: ready')).toBeInTheDocument();
  });

  it('drops the answer for a session that has ended', async () => {
    localStorage.setItem('token', JSON.stringify(session));
    const { answer } = heldAccounts({
      'Bearer example-token': account({ email: 'user@example.com' }),
      'Bearer other-token': account({ email: 'other@example.com' }),
    });
    const user = userEvent.setup();
    renderAccount();
    signInElsewhere('other-token', 'other@example.com');
    // The ended session's answer arrives last.
    await answer(1);
    await answer(0);
    expect(screen.getByText('Account: other@example.com')).toBeInTheDocument();
    expect(
      screen.queryByText('Account: user@example.com'),
    ).not.toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: 'Log in' }));
    await user.click(screen.getByRole('button', { name: 'Log out' }));
    // The login's request is answered only after the logout.
    await answer(2);
    expect(screen.getByText('Status: none')).toBeInTheDocument();
    expect(screen.queryByText(/^Account:/)).not.toBeInTheDocument();
  });

  it('says why the account failed to load', async () => {
    localStorage.setItem('token', JSON.stringify(session));
    const unexpected = vi.fn();
    onUnexpectedFailure(unexpected);
    serveApi({
      'GET /users/current': (config) => {
        throw httpError(config, 503);
      },
    });
    renderAccount();
    expect(
      await screen.findByText('Error: Request failed. Please try again.'),
    ).toBeInTheDocument();
    expect(screen.getByText('Status: failed')).toBeInTheDocument();
    expect(screen.queryByText(/^Account:/)).not.toBeInTheDocument();
    expect(unexpected).toHaveBeenCalledTimes(1);
  });
});

describe("the account's language", () => {
  // Answers the account with the given language, and each language save with
  // the account as it is saved.
  function serveAccount(language: CurrentUser['language']) {
    const saves: unknown[] = [];
    serveApi({
      'POST /tokens': () => withStatus(201, token),
      'GET /users/current': () => account({ language }),
      'PATCH /users/current': (config) => {
        const body: unknown = JSON.parse(String(config.data));
        saves.push({
          authorization: config.headers.get('Authorization'),
          body,
        });
        const saved =
          typeof body === 'object' && body !== null && 'language' in body
            ? body.language
            : undefined;
        return account({ language: isLanguage(saved) ? saved : null });
      },
    });
    return saves;
  }

  it('applies at login, over a choice made while signed out', async () => {
    const saves = serveAccount('sl');
    storeLanguage('en');
    const user = userEvent.setup();
    renderAccount();
    await user.click(screen.getByRole('button', { name: 'Log in' }));
    await vi.waitFor(() => expect(i18n.resolvedLanguage).toBe('sl'));
    expect(document.documentElement.lang).toBe('sl');
    expect(localStorage.getItem('rola.language')).toBe('sl');
    expect(saves).toEqual([]);
  });

  it('applies when a session loads again', async () => {
    localStorage.setItem('token', JSON.stringify(session));
    const saves = serveAccount('sl');
    renderAccount();
    await vi.waitFor(() => expect(i18n.resolvedLanguage).toBe('sl'));
    expect(localStorage.getItem('rola.language')).toBe('sl');
    expect(saves).toEqual([]);
  });

  it('is stored when the interface already shows it', async () => {
    localStorage.setItem('token', JSON.stringify(session));
    serveAccount('en');
    renderAccount();
    await vi.waitFor(() =>
      expect(localStorage.getItem('rola.language')).toBe('en'),
    );
    expect(i18n.resolvedLanguage).toBe('en');
  });

  it('is saved once from the interface when the account has none', async () => {
    localStorage.setItem('token', JSON.stringify(session));
    storeLanguage('sl');
    const saves = serveAccount(null);
    renderAccount();
    await vi.waitFor(() =>
      expect(saves).toEqual([
        { authorization: 'Bearer example-token', body: { language: 'sl' } },
      ]),
    );
    expect(await screen.findByText('Status: ready')).toBeInTheDocument();
    expect(i18n.resolvedLanguage).toBe('sl');
    expect(saves).toHaveLength(1);
  });

  it('is saved as an earlier version stored it when the account has none', async () => {
    onTestFinished(() => {
      // Forgets the legacy language: storage no longer holds it.
      startLanguage()();
    });
    localStorage.setItem('lang', 'sl');
    startLanguage()();
    expect(localStorage.getItem('lang')).toBeNull();
    localStorage.setItem('token', JSON.stringify(session));
    const saves = serveAccount(null);
    renderAccount();
    await vi.waitFor(() =>
      expect(saves).toEqual([
        { authorization: 'Bearer example-token', body: { language: 'sl' } },
      ]),
    );
    expect(localStorage.getItem('rola.language')).toBe('sl');
    expect(i18n.resolvedLanguage).toBe('sl');
  });

  it('is saved as the browser shows it when nothing was chosen', async () => {
    const saves = serveAccount(null);
    const user = userEvent.setup();
    renderAccount();
    await user.click(screen.getByRole('button', { name: 'Log in' }));
    await vi.waitFor(() =>
      expect(saves).toEqual([
        { authorization: 'Bearer example-token', body: { language: 'en' } },
      ]),
    );
    expect(i18n.resolvedLanguage).toBe('en');
  });
});

describe('a language chosen while the account loads', () => {
  it('is kept over the answer to a request sent before it', async () => {
    localStorage.setItem('token', JSON.stringify(session));
    const { answer } = heldAccounts({
      'Bearer example-token': account({ language: 'en' }),
    });
    renderAccount();
    // Another tab saves a click while this tab's request is out, and this
    // tab follows it.
    storeLanguage('sl');
    await answer(0);
    expect(screen.getByText('Status: ready')).toBeInTheDocument();
    expect(localStorage.getItem('rola.language')).toBe('sl');
    expect(i18n.resolvedLanguage).toBe('sl');
  });

  it('is kept when a new session of the account starts', async () => {
    localStorage.setItem('token', JSON.stringify(session));
    const { answer } = heldAccounts({
      'Bearer example-token': account({ language: 'sl' }),
      'Bearer again-token': account({ language: 'en' }),
    });
    renderAccount();
    await answer(0);
    expect(localStorage.getItem('rola.language')).toBe('sl');
    // A click in another tab, then a login there: the new session keeps the
    // loaded account until its own answer arrives.
    storeLanguage('en');
    signInElsewhere('again-token', 'user@example.com');
    expect(screen.getByText('Status: ready')).toBeInTheDocument();
    expect(localStorage.getItem('rola.language')).toBe('en');
    expect(i18n.resolvedLanguage).toBe('en');
    await answer(1);
    expect(localStorage.getItem('rola.language')).toBe('en');
  });
});

describe('a click whose save failed', () => {
  function Choose() {
    const { saveLanguage } = useContext(userContext);
    return (
      <button
        onClick={() => {
          storeLanguage('sl');
          saveLanguage('sl');
        }}
      >
        Slovenian
      </button>
    );
  }

  it('is saved again when the account loads next', async () => {
    localStorage.setItem('token', JSON.stringify(session));
    onUnexpectedFailure(vi.fn());
    const saves: unknown[] = [];
    let fail = true;
    serveApi({
      'GET /users/current': () => account({ language: 'en' }),
      'PATCH /users/current': (config) => {
        saves.push(JSON.parse(String(config.data)));
        if (fail) throw networkError(config);
        return account({ language: 'sl' });
      },
    });
    const user = userEvent.setup();
    const { unmount } = render(
      <AuthProvider>
        <Account />
        <Choose />
      </AuthProvider>,
    );
    expect(await screen.findByText('Status: ready')).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Slovenian' }));
    await vi.waitFor(() => expect(saves).toHaveLength(1));
    unmount();

    // The page loads again, and the account still has the older language.
    fail = false;
    renderAccount();
    await vi.waitFor(() => expect(saves).toHaveLength(2));
    expect(saves[1]).toEqual({ language: 'sl' });
    expect(localStorage.getItem('rola.language')).toBe('sl');
    expect(i18n.resolvedLanguage).toBe('sl');
    await vi.waitFor(() =>
      expect(localStorage.getItem('rola.language.unsaved')).toBeNull(),
    );
  });

  it("gives way to another account's language", async () => {
    localStorage.setItem('token', JSON.stringify(session));
    localStorage.setItem('rola.language.unsaved', 'other@example.com');
    storeLanguage('en');
    const saves: unknown[] = [];
    serveApi({
      'GET /users/current': () => account({ language: 'sl' }),
      'PATCH /users/current': (config) => {
        saves.push(config.data);
        return account({ language: 'sl' });
      },
    });
    renderAccount();
    expect(await screen.findByText('Status: ready')).toBeInTheDocument();
    await vi.waitFor(() =>
      expect(localStorage.getItem('rola.language')).toBe('sl'),
    );
    expect(localStorage.getItem('rola.language.unsaved')).toBeNull();
    expect(saves).toEqual([]);
  });
});
