import { render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router';
import { expect, it } from 'vitest';
import { httpError, serveApi } from '../../../test/api';
import { contest } from '../../../test/fixtures';
import { expectFailedPage } from '../../../test/pages';
import ResultsList from './ResultsList';

const older = {
  ...contest,
  id: 3,
  title: 'Spring salon',
  publish_date: '2025-05-01T10:00:00Z',
};
const newer = {
  ...contest,
  id: 2,
  title: 'Autumn salon',
  publish_date: '2025-11-01T10:00:00Z',
};
// Published at the same instant as `newer`: the later contest comes first.
const sameInstant = {
  ...contest,
  id: 4,
  title: 'Winter salon',
  publish_date: '2025-11-01T10:00:00Z',
};

function renderPage() {
  render(
    <MemoryRouter initialEntries={['/results']}>
      <ResultsList />
    </MemoryRouter>,
  );
}

it('lists the contests with published results, newest first', async () => {
  const queries: string[] = [];
  serveApi({
    'GET /contests': (_config, url) => {
      queries.push(url.search);
      return {
        count: 3,
        next: null,
        previous: null,
        results: [older, newer, sameInstant],
      };
    },
  });
  renderPage();

  expect(
    screen.getByRole('heading', { level: 1, name: 'Results' }),
  ).toBeInTheDocument();
  expect(screen.getAllByRole('heading', { level: 1 })).toHaveLength(1);
  await waitFor(() => expect(document.title).toBe('Results · Rola'));

  const rows = await screen.findAllByRole('row');
  expect(rows.map((row) => row.textContent)).toEqual([
    'Winter salonView',
    'Autumn salonView',
    'Spring salonView',
  ]);
  expect(queries).toEqual(['?results_published=true']);
  const autumn = rows[1];
  if (!autumn) {
    throw new Error('No contest row');
  }
  expect(
    within(autumn).getByRole('link', {
      name: 'View the results of Autumn salon',
    }),
  ).toHaveAttribute('href', '/results/contest/2');
});

it('says when no results are published', async () => {
  serveApi({
    'GET /contests': () => ({
      count: 0,
      next: null,
      previous: null,
      results: [],
    }),
  });
  renderPage();

  expect(await screen.findByText('No published results.')).toBeInTheDocument();
  expect(screen.queryByRole('row')).not.toBeInTheDocument();
});

it('shows a failed load on a page named Results', async () => {
  serveApi({
    'GET /contests': (config) => {
      throw httpError(config, 404);
    },
  });
  renderPage();

  await expectFailedPage(
    'Results',
    'The requested content is no longer available.',
  );
});
