import { render, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { Provider } from 'react-redux';
import { MemoryRouter, Route, Routes, useLocation } from 'react-router';
import { describe, expect, it } from 'vitest';
import AriaProviders from '../../../app/AriaProviders';
import i18n from '../../../app/i18n/config';
import { createAppStore } from '../../../app/store';
import type {
  Contest,
  ContestAuthor,
  ContestStatistics,
  PaginatedResponse,
} from '../../../shared/api/types';
import { httpError, page, serveApi } from '../../../test/api';
import { contest } from '../../../test/fixtures';
import { expectFailedPage } from '../../../test/pages';
import ContestOverview from './ContestOverview';

function ShownPath() {
  return <p>At {useLocation().pathname}</p>;
}

function renderPage() {
  render(
    <Provider store={createAppStore()}>
      <MemoryRouter initialEntries={['/organizer/contests/4']}>
        <AriaProviders>
          <Routes>
            <Route
              path="/organizer/contests/:contestId"
              element={<ContestOverview />}
            />
            <Route
              path="/organizer/contests/:contestId/edit"
              element={<ShownPath />}
            />
          </Routes>
        </AriaProviders>
      </MemoryRouter>
    </Provider>,
  );
}

const day = 86_400_000;
const daysFromNow = (days: number) =>
  new Date(Date.now() + days * day).toISOString();

// The local calendar day `days` from today, as the API writes a day.
function dayFromToday(days: number): string {
  const today = new Date();
  const moment = new Date(
    today.getFullYear(),
    today.getMonth(),
    today.getDate() + days,
  );
  const month = String(moment.getMonth() + 1).padStart(2, '0');
  const date = String(moment.getDate()).padStart(2, '0');
  return `${moment.getFullYear()}-${month}-${date}`;
}

const themes: Contest['themes'] = [
  { ...theme(2, 'Nature'), max_photos: 4 },
  { ...theme(3, 'Portraits'), max_photos: 3, is_series: true },
  theme(5, 'Night'),
];

function theme(id: number, title: string): Contest['themes'][number] {
  return {
    id,
    created: '2026-01-01T00:00:00Z',
    modified: '2026-01-01T00:00:00Z',
    title,
    is_series: false,
    max_photos: 2,
  };
}

// The contest 4 in each stage, by its dates around now.
const contests = {
  upcoming: managed(10, 40, 50),
  open: managed(-10, 20, 30),
  judging: managed(-40, -10, 10),
};

function managed(start: number, end: number, publish: number): Contest {
  return {
    ...contest,
    id: 4,
    title: 'Spring photographs',
    description: 'Photographs of spring.',
    themes,
    start_date: daysFromNow(start),
    end_date: daysFromNow(end),
    publish_date: daysFromNow(publish),
    notice_html: '<p>Entries <strong>open</strong> in spring.</p>',
    confirmation_html: '',
    club_visible: true,
    club_required: true,
  };
}

const statistics: ContestStatistics = {
  totals: {
    photos: 61,
    submissions: 40,
    authors: 12,
    accounts: 9,
    submission_sets: 10,
    paid_submission_sets: 7,
    paid_submissions: 30,
    paid_photos: 45,
  },
  themes: [
    {
      id: 2,
      title: 'Nature',
      photos: 25,
      submissions: 25,
      authors: 10,
      paid_submissions: 20,
      paid_photos: 20,
    },
    {
      id: 3,
      title: 'Portraits',
      photos: 36,
      submissions: 15,
      authors: 6,
      paid_submissions: 10,
      paid_photos: 25,
    },
    {
      id: 5,
      title: 'Night',
      photos: 0,
      submissions: 0,
      authors: 0,
      paid_submissions: 0,
      paid_photos: 0,
    },
  ],
  jury: { judges: 3, ratings: 36, expected_ratings: 90 },
  daily: [
    { date: dayFromToday(-9), submissions: 6 },
    { date: dayFromToday(-7), submissions: 30 },
    { date: dayFromToday(-2), submissions: 4 },
  ],
};

const empty: ContestStatistics = {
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
  themes: statistics.themes.map((stats) => ({
    ...stats,
    photos: 0,
    submissions: 0,
    authors: 0,
    paid_submissions: 0,
    paid_photos: 0,
  })),
  jury: { judges: 2, ratings: 0, expected_ratings: 0 },
  daily: [],
};

function author(
  id: number,
  first_name: string,
  last_name: string,
  changes: Partial<ContestAuthor> = {},
): ContestAuthor {
  return {
    id,
    first_name,
    last_name,
    club: null,
    school: null,
    themes: [{ theme: 2, photos: 1, submissions: 1 }],
    photos: 1,
    submissions: 1,
    paid: 'none',
    ...changes,
  };
}

const authors = [
  author(7, 'Ana', 'Novak', {
    club: 'FD Ljubljana',
    themes: [
      { theme: 2, photos: 4, submissions: 4 },
      { theme: 3, photos: 2, submissions: 1 },
    ],
    photos: 6,
    submissions: 5,
    paid: 'all',
  }),
  author(8, 'Bor', 'Kranjc', { school: 'OŠ Trnovo', paid: 'some' }),
  author(9, 'Cene', 'Zupan'),
];

// Answers the page's requests: the contest, its statistics and the given
// pages of its authors, by page number.
function serveOverview(
  stored: Contest,
  stats: ContestStatistics = statistics,
  authorPages: Record<string, PaginatedResponse<ContestAuthor>> = {
    '1': page(authors),
  },
  handlers: Parameters<typeof serveApi>[0] = {},
) {
  return serveApi({
    'GET /contests/4': () => stored,
    'GET /contest-statistics/4': () => stats,
    'GET /contest-authors': (_config, url) => {
      const answer = authorPages[url.searchParams.get('page') ?? ''];
      if (!answer) throw new Error(`No authors page ${url.search}`);
      return answer;
    },
    ...handlers,
  });
}

const loaded = () =>
  screen.findByRole('heading', { level: 1, name: 'Spring photographs' });

// The statistics come after the contest.
const statisticsLoaded = () =>
  screen.findByRole('heading', { level: 2, name: 'Entries per theme' });

const region = (name: string) => screen.getByRole('region', { name });

const rowTexts = (table: HTMLElement) =>
  within(table)
    .getAllByRole('row')
    .map((row) =>
      Array.from(row.querySelectorAll('th, td'), (cell) => cell.textContent),
    );

describe('contest overview', () => {
  it('loads the contest, then its statistics and authors', async () => {
    const adapter = serveOverview(contests.open);
    renderPage();
    await loaded();
    await statisticsLoaded();
    await screen.findByRole('rowheader', { name: 'Ana Novak' });

    expect(screen.getAllByRole('heading', { level: 1 })).toHaveLength(1);
    expect(document.title).toBe('Spring photographs · Rola');
    expect(
      adapter.mock.calls
        .filter(([config]) => config.url !== '/users/current')
        .map(([config]) => [config.url, config.params]),
    ).toEqual([
      ['/contests/4', { managed: true }],
      ['/contest-statistics/4', undefined],
      ['/contest-authors', { contest: 4, page: 1, page_size: 20 }],
    ]);
  });

  it('shows the stage, the next key date, Edit and the public page', async () => {
    serveOverview(contests.open);
    const user = userEvent.setup();
    renderPage();
    await loaded();

    expect(
      screen.getByText('Open for entries', { selector: '.rl-stage-chip' }),
    ).toBeInTheDocument();
    expect(
      screen.getByText('Entries close', {
        selector: '.organizer-overview__key-date',
      }).textContent,
    ).toMatch(/^Entries close \d+\s\w{3}\s\d{4},\s\d+:\d{2}$/);
    const publicPage = screen.getByRole('link', {
      name: 'View the public page (opens in a new tab)',
    });
    expect(publicPage).toHaveAttribute('href', '/contest/4/details');
    expect(publicPage).toHaveAttribute('target', '_blank');

    const edit = screen.getByRole('link', { name: 'Edit contest' });
    expect(edit).toHaveAttribute('href', '/organizer/contests/4/edit');
    await user.click(edit);
    expect(
      await screen.findByText('At /organizer/contests/4/edit'),
    ).toBeInTheDocument();
  });

  it('shows the key figures', async () => {
    serveOverview(contests.open);
    renderPage();
    await statisticsLoaded();

    const figures = region('Key figures');
    expect(
      within(figures)
        .getAllByRole('term')
        .map((term) => term.textContent),
    ).toEqual(['Photos', 'Submissions', 'Authors', 'Paid submission sets']);
    expect(
      within(figures)
        .getAllByRole('definition')
        .map((value) => value.textContent),
    ).toEqual(['61', '40', '12 from 9 accounts', '7 of 10']);
  });

  it('leaves out the accounts when each author entered with their own', async () => {
    serveOverview(contests.open, {
      ...statistics,
      totals: { ...statistics.totals, accounts: statistics.totals.authors },
    });
    renderPage();
    await statisticsLoaded();

    expect(
      within(region('Key figures'))
        .getAllByRole('definition')
        .map((value) => value.textContent),
    ).toEqual(['61', '40', '12', '7 of 10']);
  });

  it('lists the entries of each theme over the totals', async () => {
    serveOverview(contests.open);
    renderPage();
    await statisticsLoaded();

    const table = within(region('Entries per theme')).getByRole('table', {
      name: 'Entries per theme',
    });
    expect(rowTexts(table)).toEqual([
      ['Theme', 'Photos', 'Submissions', 'Authors', 'Paid submissions'],
      ['Nature', '25', '25', '10', '20'],
      ['Portraits', '36', '15', '6', '10'],
      ['Night', '0', '0', '0', '0'],
      ['Total', '61', '40', '12', '30'],
    ]);
  });

  it('leaves out the entries per theme when there is one theme', async () => {
    const single = { ...contests.open, themes: themes.slice(0, 1) };
    serveOverview(
      single,
      { ...statistics, themes: statistics.themes.slice(0, 1) },
      {
        '1': page([author(9, 'Cene', 'Zupan')]),
      },
    );
    renderPage();
    await screen.findByRole('heading', { level: 2, name: 'Jury' });

    expect(
      screen.queryByRole('heading', { name: 'Entries per theme' }),
    ).not.toBeInTheDocument();
    const table = await within(region('Authors')).findByRole('table', {
      name: 'Authors',
    });
    expect(rowTexts(table)).toEqual([
      ['Author', 'Club or school', 'Photos', 'Paid'],
      ['Cene Zupan', 'None', '1', 'Not paid'],
    ]);
  });

  it('shows the submissions per day from the start to today', async () => {
    serveOverview(contests.open);
    const user = userEvent.setup();
    renderPage();
    await statisticsLoaded();

    const daily = region('Submissions per day');
    const chart = within(daily).getByRole('img');
    expect(chart).toHaveAccessibleName(
      /^Submissions per day from .+ to .+: 40 in total, the most on .+ \(30\)\.$/,
    );
    // The table is there for assistive technology only once it is asked for.
    expect(within(daily).queryByRole('table')).not.toBeInTheDocument();
    const toggle = within(daily).getByRole('button', {
      name: 'Show as table',
    });
    expect(toggle).toHaveAttribute('aria-expanded', 'false');

    await user.click(toggle);
    expect(
      within(daily).getByRole('button', { name: 'Hide the table' }),
    ).toHaveAttribute('aria-expanded', 'true');
    const table = within(daily).getByRole('table', {
      name: 'Submissions per day',
    });
    // Ten days ago through today, with zeros on the days without any.
    expect(
      within(table)
        .getAllByRole('cell')
        .map((cell) => cell.textContent),
    ).toEqual(['0', '6', '0', '30', '0', '0', '0', '0', '4', '0', '0']);
  });

  it('shows the ratings given against those expected once judging starts', async () => {
    serveOverview(contests.judging);
    renderPage();
    await statisticsLoaded();

    const jury = region('Jury');
    expect(within(jury).getByText('3 judges')).toBeInTheDocument();
    const progress = within(jury).getByRole('progressbar', {
      name: 'Ratings given',
    });
    expect(progress).toHaveAttribute('aria-valuenow', '36');
    expect(progress).toHaveAttribute('aria-valuemax', '90');
    expect(
      within(jury).getByText('36 of 90 ratings (40 %)'),
    ).toBeInTheDocument();
  });

  it('says when judging starts while entries are open', async () => {
    serveOverview(contests.open);
    renderPage();
    await statisticsLoaded();

    const jury = region('Jury');
    expect(within(jury).getByText('3 judges')).toBeInTheDocument();
    expect(
      within(jury).getByText(/^Judging starts when entries close on /),
    ).toBeInTheDocument();
    expect(within(jury).queryByRole('progressbar')).not.toBeInTheDocument();
  });

  it('says so when judging has no paid submissions to rate', async () => {
    serveOverview(contests.judging, empty, { '1': page([]) });
    renderPage();
    await statisticsLoaded();

    const jury = region('Jury');
    expect(within(jury).getByText('2 judges')).toBeInTheDocument();
    expect(
      within(jury).getByText('There are no paid submissions to rate yet.'),
    ).toBeInTheDocument();
    expect(within(jury).queryByRole('progressbar')).not.toBeInTheDocument();
  });

  it('shows an upcoming contest without entries', async () => {
    serveOverview(contests.upcoming, empty, { '1': page([]) });
    renderPage();
    await statisticsLoaded();

    expect(
      within(region('Key figures'))
        .getAllByRole('definition')
        .map((value) => value.textContent),
    ).toEqual(['0', '0', '0', '0 of 0']);
    const daily = region('Submissions per day');
    expect(
      within(daily).getByText(
        /^Submissions show here day by day once entries open on /,
      ),
    ).toBeInTheDocument();
    expect(within(daily).queryByRole('img')).not.toBeInTheDocument();
    expect(
      within(region('Jury')).getByText(/^Judging starts when entries close/),
    ).toBeInTheDocument();
    expect(
      await within(region('Authors')).findByText('No one has entered yet.'),
    ).toBeInTheDocument();
    expect(within(region('Authors')).queryByRole('table')).toBeNull();
  });

  it('says so when an open contest has no submissions yet', async () => {
    serveOverview(contests.open, empty, { '1': page([]) });
    renderPage();
    await statisticsLoaded();

    const daily = region('Submissions per day');
    expect(within(daily).getByText('No submissions yet.')).toBeInTheDocument();
    expect(within(daily).queryByRole('img')).not.toBeInTheDocument();
  });

  it('lists the authors with their photos per theme and payment', async () => {
    serveOverview(contests.open);
    renderPage();
    await loaded();

    const table = await within(region('Authors')).findByRole('table', {
      name: 'Authors',
    });
    expect(rowTexts(table)).toEqual([
      ['Author', 'Club or school', 'Photos per theme', 'Photos', 'Paid'],
      ['Ana Novak', 'FD Ljubljana', 'Nature 4 · Portraits 2', '6', 'Paid'],
      ['Bor Kranjc', 'OŠ Trnovo', 'Nature 1', '1', 'Partly paid'],
      ['Cene Zupan', 'None', 'Nature 1', '1', 'Not paid'],
    ]);
  });

  it('pages through the authors', async () => {
    const adapter = serveOverview(contests.open, statistics, {
      '1': {
        count: 23,
        next: 'next',
        previous: null,
        results: authors,
      },
      '2': {
        count: 23,
        next: null,
        previous: 'previous',
        results: [author(30, 'Zala', 'Žagar')],
      },
    });
    const user = userEvent.setup();
    renderPage();
    const authorsRegion = await screen.findByRole('region', {
      name: 'Authors',
    });
    await within(authorsRegion).findByRole('rowheader', { name: 'Ana Novak' });
    expect(within(authorsRegion).getByText('1-20 of 23')).toBeInTheDocument();

    await user.click(
      within(authorsRegion).getByRole('button', { name: 'Go to next page' }),
    );
    expect(
      await within(authorsRegion).findByRole('rowheader', {
        name: 'Zala Žagar',
      }),
    ).toBeInTheDocument();
    expect(within(authorsRegion).getByText('21-23 of 23')).toBeInTheDocument();
    expect(
      adapter.mock.calls
        .filter(([config]) => config.url === '/contest-authors')
        .map(([config]) => config.params),
    ).toEqual([
      { contest: 4, page: 1, page_size: 20 },
      { contest: 4, page: 2, page_size: 20 },
    ]);
  });

  it('shows the settings without Edit buttons', async () => {
    serveOverview(contests.open);
    renderPage();
    await loaded();

    const settings = region('Settings');
    expect(
      within(settings)
        .getAllByRole('heading', { level: 3 })
        .map((heading) => heading.textContent),
    ).toEqual(['Details', 'Themes', 'Photographs', 'Texts']);
    expect(within(settings).queryByRole('button')).not.toBeInTheDocument();
    const details = within(settings).getByRole('region', { name: 'Details' });
    expect(
      within(details).getByText('Photographs of spring.'),
    ).toBeInTheDocument();
    const themesSummary = within(settings).getByRole('region', {
      name: 'Themes',
    });
    expect(
      within(themesSummary)
        .getAllByRole('listitem')
        .map((item) => item.textContent),
    ).toEqual([
      'NatureUp to 4 photos',
      'PortraitsUp to 3 photos · Series',
      'NightUp to 2 photos',
    ]);
    const photos = within(settings).getByRole('region', {
      name: 'Photographs',
    });
    expect(
      within(photos)
        .getAllByRole('definition')
        .map((value) => value.textContent),
    ).toEqual(['10 MB', '2500 px', '6000 px', 'None']);
    const texts = within(settings).getByRole('region', { name: 'Texts' });
    const [notice, confirmation] = within(texts).getAllByRole('definition');
    expect(notice?.querySelector('strong')).toHaveTextContent('open');
    expect(confirmation).toHaveTextContent('None');
  });

  it("shows the contest's own photograph limits in Slovenian", async () => {
    serveOverview({
      ...contests.open,
      max_file_size: 2_621_440,
      min_long_edge: null,
      max_long_edge: 3000,
      min_short_edge: 1800,
    });
    await i18n.changeLanguage('sl');
    try {
      renderPage();
      const photos = await screen.findByRole('region', {
        name: 'Fotografije',
      });
      const terms = within(photos)
        .getAllByRole('term')
        .map((term) => term.textContent);
      const values = within(photos)
        .getAllByRole('definition')
        .map((value) => value.textContent);
      expect(terms.map((term, index) => [term, values[index]])).toEqual([
        ['Največja velikost datoteke', '2,5 MB'],
        ['Najmanjša daljša stranica', 'Brez'],
        ['Največja daljša stranica', '3000 px'],
        ['Najmanjša krajša stranica', '1800 px'],
      ]);
    } finally {
      await i18n.changeLanguage('en');
    }
  });

  it('says so when the account does not manage the contest', async () => {
    serveApi({
      'GET /contests/4': (config) => {
        throw httpError(config, 404, { detail: 'No Contest matches.' });
      },
    });
    renderPage();
    await expectFailedPage(
      'Contest not found',
      'This is not one of the contests you organize.',
    );
  });

  it('shows why the contest did not load, and loads it on a retry', async () => {
    let fail = true;
    serveOverview(contests.open, statistics, undefined, {
      'GET /contests/4': (config) => {
        if (fail) throw httpError(config, 500);
        return contests.open;
      },
    });
    const user = userEvent.setup();
    renderPage();
    await expectFailedPage(
      'Contest overview',
      'Request failed. Please try again.',
    );

    fail = false;
    await user.click(screen.getByRole('button', { name: 'Try again' }));
    expect(await loaded()).toBeInTheDocument();
  });

  it('keeps the contest when its statistics fail, and loads them on a retry', async () => {
    let fail = true;
    serveOverview(contests.open, statistics, undefined, {
      'GET /contest-statistics/4': (config) => {
        if (fail) throw httpError(config, 500);
        return statistics;
      },
    });
    const user = userEvent.setup();
    renderPage();
    await loaded();
    expect(await screen.findByRole('alert')).toHaveTextContent(
      'Request failed. Please try again.',
    );
    // The authors and the settings do not need the statistics.
    expect(
      await screen.findByRole('rowheader', { name: 'Ana Novak' }),
    ).toBeInTheDocument();

    fail = false;
    await user.click(screen.getByRole('button', { name: 'Try again' }));
    expect(await statisticsLoaded()).toBeInTheDocument();
    expect(screen.queryByRole('alert')).not.toBeInTheDocument();
  });

  it('shows why the authors did not load, and loads them on a retry', async () => {
    let fail = true;
    serveOverview(contests.open, statistics, undefined, {
      'GET /contest-authors': (config) => {
        if (fail) throw httpError(config, 500);
        return page(authors);
      },
    });
    const user = userEvent.setup();
    renderPage();
    await statisticsLoaded();
    const authorsRegion = region('Authors');
    expect(await within(authorsRegion).findByRole('alert')).toHaveTextContent(
      'Request failed. Please try again.',
    );

    fail = false;
    await user.click(
      within(authorsRegion).getByRole('button', { name: 'Try again' }),
    );
    expect(
      await within(authorsRegion).findByRole('rowheader', {
        name: 'Ana Novak',
      }),
    ).toBeInTheDocument();
  });
});
