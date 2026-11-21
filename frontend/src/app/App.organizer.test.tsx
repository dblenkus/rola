import { screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { beforeEach, describe, expect, it } from 'vitest';
import './i18n/config';
import store from './store';
import { deleteMessage } from '../features/notifications/state/actions';
import type { Contest } from '../shared/api/types';
import { page, serveApi, signIn } from '../test/api';
import { open } from '../test/app';
import { account, contest } from '../test/fixtures';

beforeEach(() => {
  localStorage.clear();
  const notification = store.getState().notifications;
  if (notification) {
    store.dispatch(deleteMessage(notification.id));
  }
});

const day = 86_400_000;

// A contest of the organizer's that opens in ten days.
const managed: Contest = {
  ...contest,
  id: 4,
  title: 'Managed contest',
  start_date: new Date(Date.now() + 10 * day).toISOString(),
  end_date: new Date(Date.now() + 40 * day).toISOString(),
  publish_date: new Date(Date.now() + 50 * day).toISOString(),
};

// The contests list answers the entrant's active contests and, with
// ?managed=true, the organizer's own.
function serveContests(roles: Parameters<typeof account>[0]) {
  return serveApi({
    'GET /users/current': () => account(roles),
    'GET /contests': (_config, url) =>
      page(url.searchParams.get('managed') === 'true' ? [managed] : [contest]),
    'GET /contests/4': () => managed,
  });
}

describe('organizer section', () => {
  it('sends a signed-out visitor to login', async () => {
    serveApi({});
    open('/organizer/contests');
    await waitFor(() => expect(window.location.pathname).toBe('/login'));
  });

  it.each([
    '/organizer/contests',
    '/organizer/contests/new',
    '/organizer/contests/4',
  ])('refuses %s to an entrant', async (path) => {
    signIn();
    const adapter = serveApi({});
    open(path);
    expect(
      await screen.findByRole('heading', {
        level: 1,
        name: 'For organizers only',
      }),
    ).toBeInTheDocument();
    expect(
      adapter.mock.calls.map(([config]) => `${config.method} ${config.url}`),
    ).toEqual(['get /users/current']);
  });

  it.each([
    ['an organizer', { is_organizer: true }],
    ['a superuser', { is_superuser: true }],
  ])('lists the contests %s manages', async (_role, roles) => {
    signIn();
    serveContests(roles);
    open('/organizer/contests');
    expect(
      await screen.findByRole('link', { name: 'Managed contest' }),
    ).toBeInTheDocument();
    expect(
      screen.getByRole('heading', { level: 1, name: 'Your contests' }),
    ).toBeInTheDocument();
  });

  it('is opened from the account menu', async () => {
    signIn();
    serveContests({ is_organizer: true });
    const user = userEvent.setup();
    open('/contests');
    await screen.findByRole('heading', { name: contest.title });
    await user.click(
      screen.getByRole('button', { name: 'account of current user' }),
    );
    await user.click(
      await screen.findByRole('menuitem', { name: 'Organize contests' }),
    );
    expect(
      await screen.findByRole('link', { name: 'Managed contest' }),
    ).toBeInTheDocument();
    expect(window.location.pathname).toBe('/organizer/contests');
  });

  it('opens the new contest form from the list', async () => {
    signIn();
    serveContests({ is_organizer: true });
    const user = userEvent.setup();
    open('/organizer/contests');
    await user.click(await screen.findByRole('link', { name: 'New contest' }));
    expect(
      await screen.findByRole('heading', { level: 1, name: 'New contest' }),
    ).toBeInTheDocument();
    expect(window.location.pathname).toBe('/organizer/contests/new');
  });

  it('opens a contest it manages from the list', async () => {
    signIn();
    const adapter = serveContests({ is_organizer: true });
    const user = userEvent.setup();
    open('/organizer/contests');
    await user.click(
      await screen.findByRole('link', { name: 'Managed contest' }),
    );
    expect(
      await screen.findByRole('heading', { level: 1, name: 'Managed contest' }),
    ).toBeInTheDocument();
    expect(window.location.pathname).toBe('/organizer/contests/4');
    expect(screen.getByRole('link', { name: 'Details' })).toHaveAttribute(
      'aria-current',
      'page',
    );
    expect(
      adapter.mock.calls
        .filter(([config]) => config.url === '/contests/4')
        .map(([config]) => config.params),
    ).toEqual([{ managed: true }]);
  });

  it('is not found at a tab the contest page does not have', async () => {
    signIn();
    const adapter = serveContests({ is_organizer: true });
    open('/organizer/contests/4/photographs');
    expect(
      await screen.findByRole('heading', { level: 1, name: 'Page not found' }),
    ).toBeInTheDocument();
    expect(screen.getAllByRole('heading', { level: 1 })).toHaveLength(1);
    expect(
      adapter.mock.calls.map(([config]) => `${config.method} ${config.url}`),
    ).toEqual(['get /users/current']);
  });
});
