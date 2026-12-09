import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { beforeEach, describe, expect, it } from 'vitest';
import './i18n/config';
import store from './store';
import { deleteMessage } from '../features/notifications/state/actions';
import type { Contest, ContestStatistics } from '../shared/api/types';
import { page, serveApi, signIn } from '../test/api';
import { open } from '../test/app';
import { account, contest, submissionSet } from '../test/fixtures';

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

// The statistics of the managed contest, which has no entries yet.
const statistics: ContestStatistics = {
  totals: {
    photos: 0,
    submissions: 0,
    authors: 0,
    accounts: 0,
    submission_sets: 0,
    paid_submission_sets: 0,
    paid_submissions: 0,
    paid_photos: 0,
  },
  themes: [],
  jury: { judges: 0, ratings: 0, expected_ratings: 0 },
  daily: [],
};

// The contests list answers the entrant's active contests and, with
// ?managed=true, the organizer's own.
function serveContests(roles: Parameters<typeof account>[0]) {
  return serveApi({
    'GET /users/current': () => account(roles),
    'GET /contests': (_config, url) =>
      page(url.searchParams.get('managed') === 'true' ? [managed] : [contest]),
    'GET /contests/4': () => managed,
    'GET /contest-statistics': () => page([]),
    'GET /contest-statistics/4': () => statistics,
    'GET /contest-authors': () => page([]),
  });
}

// The authors' payment filter, named by its label and its chosen option.
const paidFilter = () =>
  within(screen.getByRole('search', { name: 'Filter authors' })).getByRole(
    'button',
    { name: /Paid/ },
  );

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
    '/organizer/contests/4/edit',
    '/organizer/contests/4/authors/7',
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

  it('opens the overview of a contest it manages from the list', async () => {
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
    expect(
      await screen.findByRole('heading', {
        level: 2,
        name: 'Jury',
      }),
    ).toBeInTheDocument();
    expect(
      adapter.mock.calls
        .filter(([config]) => config.url === '/contests/4')
        .map(([config]) => config.params),
    ).toEqual([{ managed: true }]);
  });

  it.each(['/organizer/contests/4', '/organizer/contests/new'])(
    'goes back to the contest list from %s',
    async (path) => {
      signIn();
      serveContests({ is_organizer: true });
      const user = userEvent.setup();
      open(path);
      await user.click(
        await screen.findByRole('link', { name: 'Back to your contests' }),
      );
      expect(
        await screen.findByRole('heading', { level: 1, name: 'Your contests' }),
      ).toBeInTheDocument();
      expect(window.location.pathname).toBe('/organizer/contests');
    },
  );

  it('edits a contest from its overview and goes back to it', async () => {
    signIn();
    serveContests({ is_organizer: true });
    const user = userEvent.setup();
    open('/organizer/contests/4');
    await user.click(await screen.findByRole('link', { name: 'Edit contest' }));
    expect(
      await screen.findByRole('heading', {
        level: 1,
        name: 'Edit: Managed contest',
      }),
    ).toBeInTheDocument();
    expect(window.location.pathname).toBe('/organizer/contests/4/edit');
    expect(screen.getByRole('link', { name: 'Details' })).toHaveAttribute(
      'aria-current',
      'page',
    );

    await user.click(screen.getByRole('link', { name: 'Themes' }));
    expect(window.location.pathname).toBe('/organizer/contests/4/edit/themes');
    expect(screen.getByRole('link', { name: 'Themes' })).toHaveAttribute(
      'aria-current',
      'page',
    );

    await user.click(screen.getByRole('link', { name: 'Back to overview' }));
    expect(
      await screen.findByRole('heading', { level: 1, name: 'Managed contest' }),
    ).toBeInTheDocument();
    expect(window.location.pathname).toBe('/organizer/contests/4');
  });

  it("opens an author's entries from the overview and goes back to its filters", async () => {
    signIn();
    const adapter = serveApi({
      'GET /users/current': () => account({ is_organizer: true }),
      'GET /contests/4': () => managed,
      'GET /contest-statistics/4': () => statistics,
      'GET /contest-authors': () =>
        page([
          {
            id: 7,
            first_name: 'Ana',
            last_name: 'Novak',
            club: null,
            school: null,
            themes: [{ theme: 2, photos: 1, submissions: 1 }],
            photos: 1,
            submissions: 1,
            paid: 'all' as const,
          },
        ]),
      'GET /submission-sets': () =>
        page([{ ...submissionSet, contest: managed.id }]),
      'GET /payments': () => page([]),
    });
    const user = userEvent.setup();
    open('/organizer/contests/4');
    await screen.findByRole('rowheader', { name: 'Ana Novak' });
    await user.click(paidFilter());
    await user.click(await screen.findByRole('option', { name: 'Paid' }));
    await waitFor(() => expect(window.location.search).toBe('?paid=all'));

    await user.click(await screen.findByRole('link', { name: 'Ana Novak' }));
    expect(
      await screen.findByRole('heading', { level: 1, name: 'Ana Novak' }),
    ).toBeInTheDocument();
    expect(window.location.pathname).toBe('/organizer/contests/4/authors/7');

    await user.click(screen.getByRole('link', { name: 'Back to overview' }));
    expect(
      await screen.findByRole('heading', { level: 1, name: 'Managed contest' }),
    ).toBeInTheDocument();
    expect(window.location.pathname).toBe('/organizer/contests/4');
    expect(window.location.search).toBe('?paid=all');
    await screen.findByRole('rowheader', { name: 'Ana Novak' });
    expect(paidFilter()).toHaveTextContent('Paid');
    expect(
      adapter.mock.calls
        .filter(([config]) => config.url === '/contest-authors')
        .map(([config]) => config.params),
    ).toEqual([
      { contest: 4, page: 1, page_size: 20 },
      { contest: 4, paid: 'all', page: 1, page_size: 20 },
      { contest: 4, paid: 'all', page: 1, page_size: 20 },
    ]);
  });

  it.each([
    '/organizer/contests/4/photographs',
    '/organizer/contests/4/edit/photographs',
    '/organizer/contests/4/authors',
  ])('is not found at %s', async (path) => {
    signIn();
    const adapter = serveContests({ is_organizer: true });
    open(path);
    expect(
      await screen.findByRole('heading', { level: 1, name: 'Page not found' }),
    ).toBeInTheDocument();
    expect(screen.getAllByRole('heading', { level: 1 })).toHaveLength(1);
    expect(
      adapter.mock.calls.map(([config]) => `${config.method} ${config.url}`),
    ).toEqual(['get /users/current']);
  });
});
