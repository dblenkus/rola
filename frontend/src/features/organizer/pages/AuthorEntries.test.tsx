import { render, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { Provider } from 'react-redux';
import { MemoryRouter, Route, Routes, useLocation } from 'react-router';
import { describe, expect, it } from 'vitest';
import AriaProviders from '../../../app/AriaProviders';
import { createAppStore } from '../../../app/store';
import type {
  Contest,
  Image,
  Payment,
  Submission,
  SubmissionSet,
} from '../../../shared/api/types';
import { httpError, page, serveApi } from '../../../test/api';
import { author, contest } from '../../../test/fixtures';
import { expectFailedPage } from '../../../test/pages';
import AuthorEntries from './AuthorEntries';

function ShownOverview() {
  const { pathname, search } = useLocation();
  return (
    <p>
      Overview {pathname}
      {search}
    </p>
  );
}

function renderPage(
  path = '/organizer/contests/4/authors/4',
  state: unknown = null,
) {
  // The store registers the handler of unexpected API failures.
  render(
    <Provider store={createAppStore()}>
      <MemoryRouter initialEntries={[{ pathname: path, state }]}>
        <AriaProviders>
          <Routes>
            <Route
              path="/organizer/contests/:contestId/authors/:authorId"
              element={<AuthorEntries />}
            />
            <Route
              path="/organizer/contests/:contestId"
              element={<ShownOverview />}
            />
          </Routes>
        </AriaProviders>
      </MemoryRouter>
    </Provider>,
  );
}

function theme(
  id: number,
  title: string,
  is_series = false,
): Contest['themes'][number] {
  return {
    id,
    created: '2026-01-01T00:00:00Z',
    modified: '2026-01-01T00:00:00Z',
    title,
    is_series,
    max_photos: 4,
  };
}

// The themes in the contest's order, which is not the order of their ids
// nor of the entries.
const managed: Contest = {
  ...contest,
  id: 4,
  title: 'Spring photographs',
  themes: [theme(5, 'Night'), theme(2, 'Nature'), theme(3, 'Portraits', true)],
};

const entrant = {
  ...author,
  club: 'FD Ljubljana',
  school: '',
  mentor: 'Jana Kos',
};

function file(id: number): Image {
  return {
    id,
    created: '2026-01-01T00:00:00Z',
    modified: '2026-01-01T00:00:00Z',
    file: `https://media.example/${id}.jpg`,
    thumbnail: `https://media.example/${id}-thumb.jpg`,
  };
}

function entry(
  id: number,
  themeId: number,
  title: string | null,
  files: Image[],
  description: string | null = null,
): Submission {
  return {
    id,
    created: '2026-01-01T00:00:00Z',
    modified: '2026-01-01T00:00:00Z',
    author: entrant,
    theme: themeId,
    title,
    description,
    files,
  };
}

function set(
  id: number,
  created: string,
  submissions: Submission[],
): SubmissionSet {
  return {
    id,
    created,
    modified: created,
    submissions,
    author: entrant,
    contest: 4,
  };
}

// Two uploads, the later one listed first, and an emptied one.
const sets = [
  set(12, '2026-03-02T09:30:00Z', [
    entry(21, 2, 'Fern', [file(31)], 'A fern after rain.'),
    entry(22, 3, 'Faces', [file(32), file(33), file(34)]),
  ]),
  set(11, '2026-03-01T09:30:00Z', [entry(20, 2, null, [file(30)])]),
  set(13, '2026-03-03T09:30:00Z', []),
];

const payments: Payment[] = [
  {
    id: 1,
    created: '2026-03-02T10:00:00Z',
    modified: '2026-03-02T10:00:00Z',
    submission_set: 11,
    paid: true,
  },
];

function serveAuthor(handlers: Parameters<typeof serveApi>[0] = {}) {
  return serveApi({
    'GET /contests/4': () => managed,
    'GET /submission-sets': () => page(sets),
    'GET /payments': () => page(payments),
    ...handlers,
  });
}

const loaded = () =>
  screen.findByRole('heading', { level: 1, name: 'Ana Novak' });

const region = (name: string) => screen.getByRole('region', { name });

describe('author entries', () => {
  it("loads the contest, the author's sets and their payments", async () => {
    const adapter = serveAuthor();
    renderPage();
    await loaded();

    expect(document.title).toBe('Ana Novak · Rola');
    expect(
      adapter.mock.calls
        .filter(([config]) => config.url !== '/users/current')
        .map(([config]) => [config.url, config.params]),
    ).toEqual([
      ['/contests/4', { managed: true }],
      ['/submission-sets', { contest: 4, author: '4' }],
      // The emptied set is left out.
      ['/payments', { submission_set__in: '11,12' }],
    ]);
  });

  it("shows the author's details and how much they entered", async () => {
    serveAuthor();
    renderPage();
    await loaded();

    expect(
      Array.from(
        document.querySelectorAll('.organizer-author__detail'),
        (item) => Array.from(item.children, (child) => child.textContent),
      ),
    ).toEqual([
      ['Photo club', 'FD Ljubljana'],
      ['Mentor', 'Jana Kos'],
    ]);
    expect(screen.getByText('5 photos in 3 submissions')).toBeInTheDocument();
  });

  it("groups the submissions by theme in the contest's order, by upload", async () => {
    serveAuthor();
    renderPage();
    await loaded();

    // Night has no entries of the author's.
    expect(
      screen
        .getAllByRole('heading', { level: 2 })
        .map((heading) => heading.textContent),
    ).toEqual(['Nature', 'Portraits', 'Uploads']);
    expect(
      within(region('Nature'))
        .getAllByRole('heading', { level: 3 })
        .map((heading) => heading.textContent),
    ).toEqual(['Untitled', 'Fern']);
    expect(
      within(region('Nature')).getByText('A fern after rain.'),
    ).toBeInTheDocument();
  });

  it('opens each photograph in a new tab, named by its title', async () => {
    serveAuthor();
    renderPage();
    await loaded();

    const fern = within(region('Nature')).getByRole('link', {
      name: 'Fern (opens in a new tab)',
    });
    expect(fern).toHaveAttribute('href', 'https://media.example/31.jpg');
    expect(fern).toHaveAttribute('target', '_blank');
    expect(fern).toHaveAttribute('rel', 'noopener noreferrer');
    expect(within(fern).getByRole('img')).toHaveAttribute(
      'src',
      'https://media.example/31-thumb.jpg',
    );
    expect(
      within(region('Nature')).getByRole('img', { name: 'Untitled' }),
    ).toBeInTheDocument();
  });

  it('shows a series together, each photograph named by its place', async () => {
    serveAuthor();
    renderPage();
    await loaded();

    const portraits = region('Portraits');
    expect(
      within(portraits).getByText('Series of 3 photos'),
    ).toBeInTheDocument();
    expect(
      within(portraits)
        .getAllByRole('img')
        .map((image) => image.getAttribute('alt')),
    ).toEqual([
      'Faces, photo 1 of 3',
      'Faces, photo 2 of 3',
      'Faces, photo 3 of 3',
    ]);
    // A single photograph is no series.
    expect(within(region('Nature')).queryByText(/^Series of/)).toBeNull();
  });

  it('lists the uploads by time with their photos and payment', async () => {
    serveAuthor();
    renderPage();
    await loaded();

    const table = within(region('Uploads')).getByRole('table', {
      name: 'Uploads',
    });
    const rows = within(table)
      .getAllByRole('row')
      .map((row) =>
        Array.from(row.querySelectorAll('th, td'), (cell) => cell.textContent),
      );
    expect(rows[0]).toEqual(['Uploaded', 'Photos', 'Paid']);
    // The emptied set is not an upload to show.
    expect(rows.slice(1).map(([, photos, paid]) => [photos, paid])).toEqual([
      ['1', 'Paid'],
      ['4', 'No payment'],
    ]);
    expect(rows[1]?.[0]).toMatch(/^\d+\s\w{3}\s2026,\s\d+:\d{2}$/);
    expect(within(table).queryByRole('button')).toBeNull();
  });

  it('says a set is not paid when its payment says so', async () => {
    serveAuthor({
      'GET /payments': () =>
        page([
          { ...payments[0], submission_set: 11, paid: false },
          { ...payments[0], id: 2, submission_set: 12, paid: true },
        ]),
    });
    renderPage();
    await loaded();

    expect(
      within(region('Uploads'))
        .getAllByRole('cell')
        .filter((cell) => cell.dataset.label === 'Paid')
        .map((cell) => cell.textContent),
    ).toEqual(['Not paid', 'Paid']);
  });

  it('goes back to the overview with its filters', async () => {
    serveAuthor();
    const user = userEvent.setup();
    renderPage('/organizer/contests/4/authors/4', {
      overviewSearch: '?q=ana&paid=all',
    });
    await loaded();

    const back = screen.getByRole('link', { name: 'Back to overview' });
    expect(back).toHaveAttribute(
      'href',
      '/organizer/contests/4?q=ana&paid=all',
    );
    await user.click(back);
    expect(
      await screen.findByText('Overview /organizer/contests/4?q=ana&paid=all'),
    ).toBeInTheDocument();
  });

  it('goes back to the overview without filters when opened directly', async () => {
    serveAuthor();
    renderPage();
    await loaded();
    expect(
      screen.getByRole('link', { name: 'Back to overview' }),
    ).toHaveAttribute('href', '/organizer/contests/4');
  });

  it('says so when the author has no entries in the contest', async () => {
    serveAuthor({ 'GET /submission-sets': () => page([sets[2]]) });
    renderPage();
    await expectFailedPage(
      'Author not found',
      'This author has no entries in this contest.',
    );
    expect(
      screen.getByRole('link', { name: 'Back to overview' }),
    ).toHaveAttribute('href', '/organizer/contests/4');
  });

  it('does not ask for an author id that the API cannot take', async () => {
    const adapter = serveAuthor();
    renderPage('/organizer/contests/4/authors/abc');
    await expectFailedPage(
      'Author not found',
      'This author has no entries in this contest.',
    );
    expect(adapter.mock.calls.map(([config]) => config.url)).not.toContain(
      '/submission-sets',
    );
  });

  it('says so when the account does not manage the contest', async () => {
    serveAuthor({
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

  it('shows why the entries did not load, and loads them on a retry', async () => {
    let fail = true;
    serveAuthor({
      'GET /submission-sets': (config) => {
        if (fail) throw httpError(config, 500);
        return page(sets);
      },
    });
    const user = userEvent.setup();
    renderPage();
    await expectFailedPage(
      "Author's entries",
      'Request failed. Please try again.',
    );

    fail = false;
    await user.click(screen.getByRole('button', { name: 'Try again' }));
    expect(await loaded()).toBeInTheDocument();
  });
});
