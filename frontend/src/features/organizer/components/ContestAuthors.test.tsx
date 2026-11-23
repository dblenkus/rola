import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter, Route, Routes, useLocation } from 'react-router';
import { describe, expect, it } from 'vitest';
import AriaProviders from '../../../app/AriaProviders';
import type {
  ContestAuthor,
  PaginatedResponse,
  Theme,
} from '../../../shared/api/types';
import { page, serveApi } from '../../../test/api';
import ContestAuthors from './ContestAuthors';

const themes: Theme[] = [
  {
    id: 2,
    created: '2026-01-01T00:00:00Z',
    modified: '2026-01-01T00:00:00Z',
    title: 'Nature',
    is_series: false,
    max_photos: 2,
  },
];

function author(id: number, first_name: string, last_name: string) {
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
  } satisfies ContestAuthor;
}

const authors = [author(7, 'Ana', 'Novak'), author(8, 'Bor', 'Kranjc')];

// The overview's URL search, as the way back from an author restores it.
function ShownSearch() {
  return <p>Search {useLocation().search || 'none'}</p>;
}

function ShownAuthor() {
  const { pathname, state } = useLocation();
  return (
    <p>
      At {pathname} with {JSON.stringify(state)}
    </p>
  );
}

function renderAuthors(path = '/organizer/contests/4') {
  render(
    <MemoryRouter initialEntries={[path]}>
      <AriaProviders>
        <Routes>
          <Route
            path="/organizer/contests/:contestId"
            element={
              <>
                <ContestAuthors contestId={4} themes={themes} label="Authors" />
                <ShownSearch />
              </>
            }
          />
          <Route
            path="/organizer/contests/:contestId/authors/:authorId"
            element={<ShownAuthor />}
          />
        </Routes>
      </AriaProviders>
    </MemoryRouter>,
  );
}

// Answers the authors list with `answer` for each request's query.
function serveAuthors(
  answer: (query: URLSearchParams) => PaginatedResponse<ContestAuthor> = () =>
    page(authors),
) {
  const adapter = serveApi({
    'GET /contest-authors': (_config, url) => answer(url.searchParams),
  });
  return () =>
    adapter.mock.calls
      .filter(([config]) => config.url === '/contest-authors')
      .map(([config]) => config.params);
}

const loaded = () => screen.findByRole('rowheader', { name: 'Ana Novak' });

const searchBox = () =>
  screen.getByRole('searchbox', { name: 'Search authors' });

async function choosePaid(
  user: ReturnType<typeof userEvent.setup>,
  name: string,
) {
  const filters = screen.getByRole('search', { name: 'Filter authors' });
  await user.click(within(filters).getByRole('button', { name: /Paid/ }));
  await user.click(await screen.findByRole('option', { name }));
}

describe('contest authors', () => {
  it('searches once typing pauses', async () => {
    const requests = serveAuthors();
    const user = userEvent.setup();
    renderAuthors();
    await loaded();

    await user.type(searchBox(), 'ana nov');
    // Nothing is asked while typing.
    expect(requests()).toEqual([{ contest: 4, page: 1, page_size: 20 }]);
    await waitFor(() =>
      expect(requests()).toEqual([
        { contest: 4, page: 1, page_size: 20 },
        { contest: 4, search: 'ana nov', page: 1, page_size: 20 },
      ]),
    );
    expect(await screen.findByText('Search ?q=ana+nov')).toBeInTheDocument();
  });

  it('filters by payment', async () => {
    const requests = serveAuthors();
    const user = userEvent.setup();
    renderAuthors();
    await loaded();

    await choosePaid(user, 'Partly paid');
    await waitFor(() =>
      expect(requests()).toEqual([
        { contest: 4, page: 1, page_size: 20 },
        { contest: 4, paid: 'some', page: 1, page_size: 20 },
      ]),
    );
    expect(screen.getByText('Search ?paid=some')).toBeInTheDocument();

    await choosePaid(user, 'All');
    await waitFor(() => expect(requests()).toHaveLength(3));
    expect(requests()[2]).toEqual({ contest: 4, page: 1, page_size: 20 });
    expect(screen.getByText('Search none')).toBeInTheDocument();
  });

  it('starts a changed filter from the first page', async () => {
    const requests = serveAuthors((query) => ({
      count: 23,
      next: null,
      previous: null,
      results:
        query.get('page') === '2' ? [author(30, 'Zala', 'Žagar')] : authors,
    }));
    const user = userEvent.setup();
    renderAuthors();
    await loaded();
    await user.click(screen.getByRole('button', { name: 'Go to next page' }));
    await screen.findByRole('rowheader', { name: 'Zala Žagar' });

    await choosePaid(user, 'Paid');
    await loaded();
    expect(requests()).toEqual([
      { contest: 4, page: 1, page_size: 20 },
      { contest: 4, page: 2, page_size: 20 },
      { contest: 4, paid: 'all', page: 1, page_size: 20 },
    ]);
    expect(screen.getByText('1-20 of 23')).toBeInTheDocument();
  });

  it('takes its filters from the URL', async () => {
    const requests = serveAuthors();
    renderAuthors('/organizer/contests/4?q=ana&paid=all');
    await loaded();

    expect(requests()).toEqual([
      { contest: 4, search: 'ana', paid: 'all', page: 1, page_size: 20 },
    ]);
    expect(searchBox()).toHaveValue('ana');
    const filters = screen.getByRole('search', { name: 'Filter authors' });
    expect(
      within(filters).getByRole('button', { name: /Paid/ }),
    ).toHaveTextContent('Paid');
  });

  it('ignores a payment filter that it does not know', async () => {
    const requests = serveAuthors();
    renderAuthors('/organizer/contests/4?paid=maybe');
    await loaded();
    expect(requests()).toEqual([{ contest: 4, page: 1, page_size: 20 }]);
  });

  it('says when no author matches and clears the filters', async () => {
    const requests = serveAuthors((query) =>
      query.has('search') || query.has('paid') ? page([]) : page(authors),
    );
    const user = userEvent.setup();
    renderAuthors('/organizer/contests/4?q=zzz&paid=none');

    expect(await screen.findByText('No authors match.')).toBeInTheDocument();
    expect(screen.queryByText('No one has entered yet.')).toBeNull();
    expect(searchBox()).toHaveValue('zzz');
    expect(screen.queryByRole('table')).toBeNull();

    await user.click(screen.getByRole('button', { name: 'Clear filters' }));
    await loaded();
    expect(searchBox()).toHaveValue('');
    expect(screen.getByText('Search none')).toBeInTheDocument();
    expect(requests()).toEqual([
      { contest: 4, search: 'zzz', paid: 'none', page: 1, page_size: 20 },
      { contest: 4, page: 1, page_size: 20 },
    ]);
  });

  it('keeps the search field while a search matches no one', async () => {
    serveAuthors((query) => (query.has('search') ? page([]) : page(authors)));
    const user = userEvent.setup();
    renderAuthors();
    await loaded();

    await user.type(searchBox(), 'zzz');
    expect(await screen.findByText('No authors match.')).toBeInTheDocument();
    expect(searchBox()).toHaveFocus();
    await user.clear(searchBox());
    expect(await loaded()).toBeInTheDocument();
    expect(searchBox()).toHaveFocus();
  });

  it('shows no filters for a contest without authors', async () => {
    serveAuthors(() => page([]));
    renderAuthors();
    expect(
      await screen.findByText('No one has entered yet.'),
    ).toBeInTheDocument();
    expect(screen.queryByRole('search')).toBeNull();
  });

  it("links each name to the author's entries with the overview's filters", async () => {
    serveAuthors();
    const user = userEvent.setup();
    renderAuthors('/organizer/contests/4?paid=none');
    await loaded();

    const link = screen.getByRole('link', { name: 'Ana Novak' });
    expect(link).toHaveAttribute('href', '/organizer/contests/4/authors/7');
    await user.click(link);
    expect(
      await screen.findByText(
        'At /organizer/contests/4/authors/7 with {"overviewSearch":"?paid=none"}',
      ),
    ).toBeInTheDocument();
  });
});
