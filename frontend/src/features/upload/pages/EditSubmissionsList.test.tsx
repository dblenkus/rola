import { screen, within } from '@testing-library/react';
import { beforeEach, expect, it } from 'vitest';
import '../../../app/i18n/config';
import { page, serveApi, signIn } from '../../../test/api';
import { open } from '../../../test/app';
import { author, contest, submission } from '../../../test/fixtures';

beforeEach(() => {
  localStorage.clear();
  signIn();
  serveApi({
    'GET /contests': () => page([contest]),
    'GET /submissions': () => page([submission(11, 'Forest')]),
  });
});

it('labels each cell with its column for the phone layout', async () => {
  open('/user/submissions');
  const row = await screen.findByRole('row', { name: /Ana Novak/ });
  expect(
    within(row)
      .getAllByRole('cell')
      .map((cell) => cell.getAttribute('data-label')),
  ).toEqual([
    'Contest',
    'Author',
    'Number of themes',
    'Number of photos',
    null,
  ]);
  expect(
    screen.getByRole('heading', { level: 1, name: 'Edit submissions' }),
  ).toBeInTheDocument();
});

it("links each row's Edit to the form of that author's entry", async () => {
  open('/user/submissions');
  const row = await screen.findByRole('row', { name: /Ana Novak/ });
  expect(within(row).getByRole('link', { name: 'Edit' })).toHaveAttribute(
    'href',
    `/contest/${contest.id}/entries/${author.id}/edit`,
  );
  expect(
    screen.queryByText(/not available yet/, { exact: false }),
  ).not.toBeInTheDocument();
});
