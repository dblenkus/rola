import { render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router';
import { act } from 'react';
import { describe, expect, it, onTestFinished } from 'vitest';
import i18n from '../../../app/i18n/config';
import type { Contest, ContestCounts } from '../../../shared/api/types';
import { formatDate, formatTime } from '../../../shared/utils/formatDate';
import { httpError, page, serveApi } from '../../../test/api';
import { contest } from '../../../test/fixtures';
import OrganizerContests from './OrganizerContests';

const day = 86_400_000;

// A moment the given number of days from now, as the API sends it.
const fromNow = (days: number) => new Date(Date.now() + days * day);

function managedContest(
  id: number,
  title: string,
  [start, end, publish]: [number, number, number],
  themeCount: number,
): Contest {
  return {
    ...contest,
    id,
    title,
    start_date: fromNow(start).toISOString(),
    end_date: fromNow(end).toISOString(),
    publish_date: fromNow(publish).toISOString(),
    themes: Array.from({ length: themeCount }, (_, index) => ({
      id: id * 10 + index,
      created: '2026-01-01T00:00:00Z',
      modified: '2026-01-01T00:00:00Z',
      title: `Theme ${index + 1}`,
      is_series: false,
      max_photos: 2,
    })),
  };
}

const upcoming = managedContest(1, 'Spring', [12, 40, 50], 0);
const open = managedContest(2, 'Winter', [-5, 20, 30], 1);
const judging = managedContest(3, 'Autumn', [-40, -5, 10], 2);
const lastYear = managedContest(4, 'Last year', [-100, -60, -30], 3);
const longAgo = managedContest(5, 'Long ago', [-200, -150, -120], 1);

const counts = (
  { id }: Contest,
  authors: number,
  photos: number,
  // Fewer than the photographs, as with a series, so that a row showing
  // the submissions instead would fail.
): ContestCounts => ({ id, authors, submissions: Math.max(photos - 1, 0), photos });

// The page with the given contests and the counts of those that have them.
function renderPage(contests: Contest[], contestCounts: ContestCounts[] = []) {
  const adapter = serveApi({
    'GET /contests': (_config, url) => {
      // Only the contests the account manages.
      expect(url.searchParams.get('managed')).toBe('true');
      return page(contests);
    },
    'GET /contest-statistics': () => page(contestCounts),
  });
  render(
    <MemoryRouter>
      <OrganizerContests />
    </MemoryRouter>,
  );
  return adapter;
}

const rowsOf = (list: HTMLElement | undefined) => {
  if (!list) throw new Error('No such list');
  return within(list).getAllByRole('listitem');
};

// The row of the contest with the given title, once the list has loaded.
async function rowOf(title: string): Promise<HTMLElement> {
  const row = (await screen.findByRole('link', { name: title })).closest('li');
  if (!row) throw new Error(`${title} is not in a row`);
  return row;
}

function part(row: HTMLElement, selector: string): HTMLElement {
  const element = row.querySelector<HTMLElement>(selector);
  if (!element) throw new Error(`The row has no ${selector}`);
  return element;
}

const rowTitle = (row: HTMLElement) =>
  within(row).getByRole('heading').textContent;

// The texts of the row's facts, in order.
const factsOf = (row: HTMLElement) =>
  Array.from(
    part(row, '.organizer-contest-row__facts').querySelectorAll('p'),
    (fact) => fact.textContent,
  );

describe('organizer contests', () => {
  it('is the page of the contests the account manages', async () => {
    renderPage([upcoming]);
    await screen.findByRole('link', { name: 'Spring' });
    const headings = screen.getAllByRole('heading', { level: 1 });
    expect(headings).toHaveLength(1);
    expect(headings[0]).toHaveTextContent('Your contests');
    expect(document.title).toBe('Your contests · Rola');
    expect(screen.getByRole('link', { name: 'New contest' })).toHaveAttribute(
      'href',
      '/organizer/contests/new',
    );
  });

  it('lists the current contests by their next date, then the past ones', async () => {
    renderPage([longAgo, open, lastYear, upcoming, judging]);
    const [current, past] = await screen.findAllByRole('list');
    expect(rowsOf(current).map(rowTitle)).toEqual([
      'Autumn',
      'Spring',
      'Winter',
    ]);
    for (const row of rowsOf(current)) {
      expect(row).toHaveClass('rl-contest-row');
      expect(within(row).getByRole('heading')).toHaveProperty('tagName', 'H2');
    }

    expect(
      screen.getByRole('heading', { level: 2, name: 'Past contests' }),
    ).toHaveClass('rl-contest-list__section-label');
    expect(past).toBe(screen.getByRole('list', { name: 'Past contests' }));
    expect(rowsOf(past).map(rowTitle)).toEqual(['Last year', 'Long ago']);
    for (const row of rowsOf(past)) {
      expect(within(row).getByRole('heading')).toHaveProperty('tagName', 'H3');
    }
  });

  it('links each contest to its management page', async () => {
    renderPage([open]);
    expect(await screen.findByRole('link', { name: 'Winter' })).toHaveAttribute(
      'href',
      '/organizer/contests/2',
    );
  });

  it.each([
    [upcoming, 'Upcoming', 1],
    [open, 'Open for entries', 2],
    [judging, 'Judging', 3],
    [lastYear, 'Results published', 4],
  ])(
    'shows the stage of %#: its name and the strip up to it',
    async (managed, name, filled) => {
      renderPage([managed]);
      const row = await rowOf(managed.title);
      expect(part(row, '.rl-contest-row__stage-name')).toHaveTextContent(name);
      const stage = part(row, '.rl-contest-row__stage');
      // The name says what the strip and the step show.
      expect(stage).toHaveAttribute('aria-hidden', 'true');
      expect(stage.querySelectorAll('.rl-strip__seg')).toHaveLength(4);
      expect(stage.querySelectorAll('.rl-strip__seg--on')).toHaveLength(filled);
      expect(stage.querySelector('.rl-contest-row__step')).toHaveTextContent(
        `${filled} / 4`,
      );
    },
  );

  it('counts the themes, and says when there are none yet', async () => {
    renderPage([upcoming, open, judging]);
    expect(await rowOf('Spring')).toHaveTextContent('No themes yet');
    expect(
      within(await rowOf('Spring')).getByText('No themes yet'),
    ).toHaveClass('rl-contest-row__fact--muted');
    expect(await rowOf('Winter')).toHaveTextContent('1 theme');
    expect(await rowOf('Autumn')).toHaveTextContent('2 themes');
  });

  it('counts the authors and photographs after the themes', async () => {
    renderPage([open, judging], [counts(open, 1, 1), counts(judging, 9, 27)]);
    expect(factsOf(await rowOf('Winter'))).toEqual([
      '1 theme',
      '1 author',
      '1 photo',
    ]);
    const autumn = await rowOf('Autumn');
    expect(factsOf(autumn)).toEqual(['2 themes', '9 authors', '27 photos']);
    // Secondary to the theme count.
    expect(within(autumn).getByText('9 authors')).toHaveClass(
      'rl-contest-row__fact--muted',
    );
    expect(within(autumn).getByText('27 photos')).toHaveClass(
      'rl-contest-row__fact--muted',
    );
  });

  it('says when a contest has no entries yet', async () => {
    renderPage([upcoming, open], [counts(upcoming, 0, 0), counts(open, 0, 0)]);
    expect(factsOf(await rowOf('Spring'))).toEqual([
      'No themes yet',
      'No entries yet',
    ]);
    const winter = await rowOf('Winter');
    expect(factsOf(winter)).toEqual(['1 theme', 'No entries yet']);
    expect(within(winter).getByText('No entries yet')).toHaveClass(
      'rl-contest-row__fact--muted',
    );
  });

  it('shows no counts for a contest that the counts leave out', async () => {
    renderPage([open, judging], [counts(judging, 2, 5)]);
    expect(factsOf(await rowOf('Winter'))).toEqual(['1 theme']);
    expect(factsOf(await rowOf('Autumn'))).toEqual([
      '2 themes',
      '2 authors',
      '5 photos',
    ]);
  });

  it('counts in the plural forms of Slovenian', async () => {
    onTestFinished(async () => {
      await i18n.changeLanguage('en');
    });
    await act(async () => {
      await i18n.changeLanguage('sl');
    });
    const counted = [1, 2, 3, 5].map(
      (count) =>
        [
          count,
          managedContest(10 + count, `Contest ${count}`, [-5, 20, 30], 1),
        ] as const,
    );
    renderPage(
      counted.map(([, managed]) => managed),
      counted.map(([count, managed]) => counts(managed, count, count)),
    );
    expect(factsOf(await rowOf('Contest 1')).slice(1)).toEqual([
      '1 avtor',
      '1 fotografija',
    ]);
    expect(factsOf(await rowOf('Contest 2')).slice(1)).toEqual([
      '2 avtorja',
      '2 fotografiji',
    ]);
    expect(factsOf(await rowOf('Contest 3')).slice(1)).toEqual([
      '3 avtorji',
      '3 fotografije',
    ]);
    expect(factsOf(await rowOf('Contest 5')).slice(1)).toEqual([
      '5 avtorjev',
      '5 fotografij',
    ]);
  });

  it('says in Slovenian when a contest has no entries yet', async () => {
    onTestFinished(async () => {
      await i18n.changeLanguage('en');
    });
    await act(async () => {
      await i18n.changeLanguage('sl');
    });
    renderPage([open], [counts(open, 0, 0)]);
    expect(factsOf(await rowOf('Winter'))).toEqual(['1 tema', 'Še brez del']);
  });

  it.each([
    [upcoming, 'Entries open', upcoming.start_date],
    [open, 'Entries close', open.end_date],
    [judging, 'Results due', judging.publish_date],
    [lastYear, 'Results published', lastYear.publish_date],
  ])('shows the next key date of %#', async (managed, label, instant) => {
    renderPage([managed]);
    const date = part(await rowOf(managed.title), '.rl-contest-row__date');
    const moment = new Date(instant);
    expect(
      [
        '.rl-contest-row__date-label',
        '.rl-contest-row__date-value',
        '.rl-contest-row__date-note',
      ].map((selector) => part(date, selector).textContent),
    ).toEqual([label, formatDate(moment, 'en'), formatTime(moment)]);
  });

  it('shows when entries close early because the results came out first', async () => {
    const early = managedContest(6, 'Early', [-5, 30, 20], 1);
    renderPage([early]);
    const row = await rowOf('Early');
    expect(part(row, '.rl-contest-row__date-value').textContent).toBe(
      formatDate(new Date(early.publish_date), 'en'),
    );
  });

  it('has no past section without past contests', async () => {
    renderPage([open]);
    await screen.findByRole('link', { name: 'Winter' });
    expect(screen.getAllByRole('list')).toHaveLength(1);
    expect(screen.queryByText('Past contests')).not.toBeInTheDocument();
  });

  it('says so when the account manages no contests', async () => {
    renderPage([]);
    expect(await screen.findByRole('alert')).toHaveTextContent(
      'You do not organize any contests yet. Create one with New contest.',
    );
    expect(screen.queryByRole('list')).not.toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'New contest' })).toBeVisible();
  });

  it('shows why the contests could not be loaded', async () => {
    serveApi({
      'GET /contests': (config) => {
        throw httpError(config, 403, { detail: 'Forbidden' });
      },
      'GET /contest-statistics': () => page([]),
    });
    render(
      <MemoryRouter>
        <OrganizerContests />
      </MemoryRouter>,
    );
    expect(await screen.findByRole('alert')).toHaveTextContent(
      'You do not have permission to perform this action.',
    );
    await waitFor(() =>
      expect(screen.queryByRole('progressbar')).not.toBeInTheDocument(),
    );
  });

  it('lists the contests without counts when the counts could not be loaded', async () => {
    serveApi({
      'GET /contests': () => page([open]),
      'GET /contest-statistics': (config) => {
        throw httpError(config, 403, { detail: 'Forbidden' });
      },
    });
    render(
      <MemoryRouter>
        <OrganizerContests />
      </MemoryRouter>,
    );
    const [row] = rowsOf((await screen.findAllByRole('list'))[0]);
    expect(within(row).getByRole('link', { name: 'Winter' })).toBeVisible();
    expect(row).toHaveTextContent('1 theme');
    expect(row).not.toHaveTextContent(/author|photo|No entries yet/);
    expect(screen.queryByRole('alert')).not.toBeInTheDocument();
  });
});
