import { act, render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter, Route, Routes } from 'react-router';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { onUnexpectedFailure } from '../../../shared/api/client';
import { httpError, serveApi, signIn } from '../../../test/api';
import { account } from '../../../test/fixtures';
import AuthProvider from './AuthProvider';
import OrganizerRoute from './OrganizerRoute';
import PrivateRoute from './PrivateRoute';

beforeEach(() => {
  localStorage.clear();
  signIn();
});

function renderGuarded(content = <p>Organizer content</p>) {
  render(
    <AuthProvider>
      <MemoryRouter initialEntries={['/organizer']}>
        <Routes>
          <Route
            path="/organizer"
            element={
              <PrivateRoute>
                <OrganizerRoute>{content}</OrganizerRoute>
              </PrivateRoute>
            }
          />
        </Routes>
      </MemoryRouter>
    </AuthProvider>,
  );
}

describe('organizer pages', () => {
  it('wait for the account', () => {
    serveApi({ 'GET /users/current': () => new Promise(() => {}) });
    renderGuarded();
    expect(
      screen.getByRole('progressbar', { name: 'Loading' }),
    ).toBeInTheDocument();
    expect(screen.queryByText('Organizer content')).not.toBeInTheDocument();
  });

  it('are refused to an entrant', async () => {
    serveApi({});
    renderGuarded();
    expect(
      await screen.findByRole('heading', {
        level: 1,
        name: 'For organizers only',
      }),
    ).toBeInTheDocument();
    expect(screen.getAllByRole('heading', { level: 1 })).toHaveLength(1);
    expect(
      screen.getByText(
        'Only contest organizers can open this page, and your account is not an organizer.',
      ),
    ).toBeInTheDocument();
    expect(document.title).toBe('For organizers only · Rola');
    expect(screen.queryByText('Organizer content')).not.toBeInTheDocument();
  });

  it.each([
    ['an organizer', { is_organizer: true }],
    ['a superuser', { is_superuser: true }],
  ])('open for %s', async (_name, roles) => {
    serveApi({ 'GET /users/current': () => account(roles) });
    renderGuarded();
    expect(await screen.findByText('Organizer content')).toBeInTheDocument();
    expect(screen.queryByRole('heading')).not.toBeInTheDocument();
  });

  it('say why the account failed to load', async () => {
    onUnexpectedFailure(vi.fn());
    serveApi({
      'GET /users/current': (config) => {
        throw httpError(config, 503);
      },
    });
    renderGuarded();
    expect(
      await screen.findByRole('heading', {
        level: 1,
        name: 'Organize contests',
      }),
    ).toBeInTheDocument();
    expect(screen.getByRole('alert')).toHaveTextContent(
      'Request failed. Please try again.',
    );
    expect(screen.queryByText('Organizer content')).not.toBeInTheDocument();
  });

  it('ask for the account again after it failed to load', async () => {
    onUnexpectedFailure(vi.fn());
    let failures = 1;
    const adapter = serveApi({
      'GET /users/current': (config) => {
        if (failures > 0) {
          failures -= 1;
          throw httpError(config, 503);
        }
        return account({ is_organizer: true });
      },
    });
    const user = userEvent.setup();
    renderGuarded();
    await user.click(await screen.findByRole('button', { name: 'Try again' }));
    expect(await screen.findByText('Organizer content')).toBeInTheDocument();
    expect(screen.queryByRole('alert')).not.toBeInTheDocument();
    expect(
      adapter.mock.calls.map(([config]) => `${config.method} ${config.url}`),
    ).toEqual(['get /users/current', 'get /users/current']);
  });

  it('keep what is typed when the same account signs in again', async () => {
    const adapter = serveApi({
      'GET /users/current': () => account({ is_organizer: true }),
    });
    const user = userEvent.setup();
    renderGuarded(<input aria-label="Contest name" />);
    await user.type(await screen.findByLabelText('Contest name'), 'Spring');
    // Another tab signs the same account in again.
    signIn('signed-in-again');
    act(() => {
      window.dispatchEvent(new StorageEvent('storage', { key: 'token' }));
    });
    expect(screen.getByLabelText('Contest name')).toHaveValue('Spring');
    // The new session's own answer replaces the earlier one.
    await vi.waitFor(() => expect(adapter).toHaveBeenCalledTimes(2));
    expect(
      adapter.mock.calls.map(([config]) => config.headers.get('Authorization')),
    ).toEqual(['Bearer signed-in', 'Bearer signed-in-again']);
    expect(screen.getByLabelText('Contest name')).toHaveValue('Spring');
  });
});
