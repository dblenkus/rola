import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent, { type UserEvent } from '@testing-library/user-event';
import type { InternalAxiosRequestConfig } from 'axios';
import { Provider } from 'react-redux';
import { MemoryRouter, Route, Routes } from 'react-router';
import { describe, expect, it } from 'vitest';
import AriaProviders from '../../../app/AriaProviders';
import { createAppStore } from '../../../app/store';
import type { Contest, Theme } from '../../../shared/api/types';
import { httpError, serveApi } from '../../../test/api';
import { contest } from '../../../test/fixtures';
import ManageContest from './ManageContest';

function renderPage(path = '/organizer/contests/4/edit/themes') {
  const store = createAppStore();
  render(
    <Provider store={store}>
      <MemoryRouter initialEntries={[path]}>
        <AriaProviders>
          <Routes>
            <Route
              path="/organizer/contests/:contestId/edit/:tab?"
              element={<ManageContest />}
            />
          </Routes>
        </AriaProviders>
      </MemoryRouter>
    </Provider>,
  );
  return store;
}

const day = 86_400_000;
const daysFromNow = (days: number) =>
  new Date(Date.now() + days * day).toISOString();

const nature: Theme = {
  id: 2,
  created: '2026-01-01T00:00:00Z',
  modified: '2026-01-01T00:00:00Z',
  title: 'Nature',
  is_series: false,
  max_photos: 2,
};

const portraits: Theme = {
  ...nature,
  id: 3,
  title: 'Portraits',
  is_series: true,
  max_photos: 4,
};

// The contest 4 with two themes in each stage, by its dates around now.
const contests = {
  upcoming: managed(10, 40, 50),
  open: managed(-10, 20, 30),
  judging: managed(-40, -10, 10),
  published: managed(-60, -30, -10),
};

function managed(start: number, end: number, publish: number): Contest {
  return {
    ...contest,
    id: 4,
    title: 'Spring photographs',
    start_date: daysFromNow(start),
    end_date: daysFromNow(end),
    publish_date: daysFromNow(publish),
    themes: [nature, portraits],
  };
}

function body(config: InternalAxiosRequestConfig): unknown {
  return JSON.parse(String(config.data));
}

// Answers the page's load of the contest with the given one.
function serveContest(
  shown: Contest,
  handlers: Parameters<typeof serveApi>[0] = {},
) {
  return serveApi({ 'GET /contests/4': () => shown, ...handlers });
}

const writes = (adapter: ReturnType<typeof serveApi>) =>
  adapter.mock.calls
    .filter(([config]) => config.method !== 'get')
    .map(([config]) => [`${config.method} ${config.url}`, body(config)]);

const row = (name: string) => screen.getByRole('group', { name });

const rowNames = () =>
  screen.getAllByRole('group').map((group) => group.getAttribute('aria-label'));

const loaded = () =>
  screen.findByRole('heading', { level: 2, name: /^Themes · / });

const save = (user: UserEvent) =>
  user.click(screen.getByRole('button', { name: 'Save changes' }));

// The line above the buttons that says what is unsaved.
const status = () =>
  document.querySelector('.organizer-themes .rl-btn-bar__note')?.textContent ??
  null;

async function retype(user: UserEvent, field: HTMLElement, text: string) {
  await user.clear(field);
  await user.type(field, text);
}

const titleOf = (group: HTMLElement) =>
  within(group).getByRole('textbox', { name: 'Title' });

const photosOf = (group: HTMLElement) =>
  within(group).getByRole('textbox', { name: 'Most photos per entrant' });

// Whether the browser would ask before it leaves the page.
function leaveAsks(): boolean {
  const event = new Event('beforeunload', { cancelable: true });
  window.dispatchEvent(event);
  return event.defaultPrevented;
}

describe('manage contest themes', () => {
  it('lists the themes in a row each, with one Save for them all', async () => {
    const adapter = serveContest(contests.upcoming);
    renderPage();
    await loaded();

    expect(screen.getAllByRole('heading', { level: 1 })).toHaveLength(1);
    expect(screen.getByRole('heading', { level: 2 })).toHaveTextContent(
      'Themes · 2',
    );
    const tabs = screen.getByRole('navigation', { name: 'Contest settings' });
    expect(within(tabs).getByRole('link', { name: 'Themes' })).toHaveAttribute(
      'aria-current',
      'page',
    );
    expect(rowNames()).toEqual(['Theme Nature', 'Theme Portraits']);
    const second = row('Theme Portraits');
    expect(titleOf(second)).toHaveValue('Portraits');
    expect(photosOf(second)).toHaveValue('4');
    expect(
      within(second).getByRole('checkbox', { name: 'Series' }),
    ).toBeChecked();
    expect(
      screen.getAllByRole('button', { name: 'Save changes' }),
    ).toHaveLength(1);
    expect(screen.queryByRole('button', { name: 'Save' })).toBeNull();
    expect(screen.getByRole('button', { name: 'Discard' })).toHaveAttribute(
      'aria-disabled',
      'true',
    );
    expect(status()).toBeNull();
    expect(adapter.mock.calls.map(([config]) => config.url)).toEqual([
      '/contests/4',
    ]);
  });

  it('says how to start when the contest has no themes', async () => {
    serveContest({ ...contests.upcoming, themes: [] });
    renderPage();
    await loaded();
    expect(screen.getByRole('heading', { level: 2 })).toHaveTextContent(
      'Themes · 0',
    );
    expect(
      screen.getByText(
        'This contest has no themes yet. Add the first one below.',
      ),
    ).toBeInTheDocument();
    expect(screen.queryByRole('group')).not.toBeInTheDocument();
  });

  it('keeps the contest when the tab changes', async () => {
    const adapter = serveContest(contests.upcoming);
    const user = userEvent.setup();
    renderPage('/organizer/contests/4/edit');
    await screen.findByRole('heading', { level: 2, name: 'Basics' });
    await user.click(screen.getByRole('link', { name: 'Themes' }));
    await loaded();
    await user.click(screen.getByRole('link', { name: 'Details' }));
    await screen.findByRole('heading', { level: 2, name: 'Basics' });
    expect(adapter).toHaveBeenCalledTimes(1);
  });

  it('saves a rename, an addition and a removal with one request', async () => {
    const wild = { ...nature, title: 'Wild nature' };
    const night: Theme = {
      ...nature,
      id: 9,
      title: 'Night',
      is_series: true,
      max_photos: 3,
    };
    const adapter = serveContest(contests.upcoming, {
      'PATCH /contests/4': () => ({
        ...contests.upcoming,
        themes: [wild, night],
      }),
    });
    const store = renderPage();
    const user = userEvent.setup();
    await loaded();
    await retype(user, titleOf(row('Theme Nature')), 'Wild nature ');
    expect(status()).toBe('1 unsaved change');
    await user.click(screen.getByRole('button', { name: 'Remove Portraits' }));
    expect(status()).toBe('2 unsaved changes · 1 theme will be deleted');
    await user.click(screen.getByRole('button', { name: 'Add theme' }));
    const added = row('New theme 1');
    await user.type(titleOf(added), 'Night');
    await user.type(photosOf(added), '3');
    await user.click(
      within(row('Theme Night')).getByRole('checkbox', { name: 'Series' }),
    );
    expect(status()).toBe('3 unsaved changes · 1 theme will be deleted');
    await save(user);

    await waitFor(() =>
      expect(rowNames()).toEqual(['Theme Wild nature', 'Theme Night']),
    );
    expect(writes(adapter)).toEqual([
      [
        'patch /contests/4',
        {
          themes: [
            { id: 2, title: 'Wild nature ', max_photos: 2, is_series: false },
            { title: 'Night', max_photos: 3, is_series: true },
          ],
        },
      ],
    ]);
    // The rows are the stored themes now.
    expect(titleOf(row('Theme Wild nature'))).toHaveValue('Wild nature');
    expect(screen.getByRole('heading', { level: 2 })).toHaveTextContent(
      'Themes · 2',
    );
    expect(status()).toBeNull();
    expect(store.getState().notifications).toMatchObject({
      severity: 'success',
      message: 'Changes to Spring photographs were saved.',
    });

    await save(user);
    expect(screen.getByRole('alert')).toHaveTextContent(
      'Nothing has changed, so there is nothing to save.',
    );
    expect(writes(adapter)).toHaveLength(1);
  });

  it('takes a removal back with Undo', async () => {
    const adapter = serveContest(contests.upcoming);
    renderPage();
    const user = userEvent.setup();
    await loaded();
    await user.click(screen.getByRole('button', { name: 'Remove Nature' }));
    expect(
      within(row('Theme Nature')).queryByRole('textbox'),
    ).not.toBeInTheDocument();
    expect(status()).toBe('1 unsaved change · 1 theme will be deleted');
    expect(leaveAsks()).toBe(true);

    await user.click(
      screen.getByRole('button', { name: 'Undo removing Nature' }),
    );
    expect(titleOf(row('Theme Nature'))).toHaveValue('Nature');
    expect(status()).toBeNull();
    expect(leaveAsks()).toBe(false);
    await save(user);
    expect(screen.getByRole('alert')).toHaveTextContent(
      'Nothing has changed, so there is nothing to save.',
    );
    expect(writes(adapter)).toEqual([]);
  });

  it('goes back to the stored themes with Discard', async () => {
    const adapter = serveContest(contests.upcoming);
    renderPage();
    const user = userEvent.setup();
    await loaded();
    await retype(user, titleOf(row('Theme Nature')), 'Wild');
    await user.click(screen.getByRole('button', { name: 'Remove Portraits' }));
    await user.click(screen.getByRole('button', { name: 'Add theme' }));
    const discard = screen.getByRole('button', { name: 'Discard' });
    expect(discard).not.toHaveAttribute('aria-disabled');
    await user.click(discard);

    expect(rowNames()).toEqual(['Theme Nature', 'Theme Portraits']);
    expect(titleOf(row('Theme Nature'))).toHaveValue('Nature');
    expect(titleOf(row('Theme Portraits'))).toHaveValue('Portraits');
    expect(status()).toBeNull();
    expect(discard).toHaveAttribute('aria-disabled', 'true');
    expect(writes(adapter)).toEqual([]);
  });

  it('checks every kept theme before it saves', async () => {
    const adapter = serveContest(contests.upcoming);
    renderPage();
    const user = userEvent.setup();
    await loaded();
    await user.clear(titleOf(row('Theme Nature')));
    await user.click(screen.getByRole('button', { name: 'Add theme' }));
    await save(user);

    expect(titleOf(row('Theme Nature'))).toHaveAccessibleDescription(
      'Enter a title.',
    );
    const added = row('New theme 1');
    expect(titleOf(added)).toHaveAccessibleDescription('Enter a title.');
    expect(photosOf(added)).toHaveAccessibleDescription(
      'Enter a number of photos.',
    );
    expect(screen.getByRole('alert')).toHaveTextContent(
      'Fix the marked fields, then save again.',
    );
    expect(writes(adapter)).toEqual([]);
  });

  it('keeps at least one theme', async () => {
    const adapter = serveContest(contests.upcoming);
    renderPage();
    const user = userEvent.setup();
    await loaded();
    await user.click(screen.getByRole('button', { name: 'Remove Nature' }));
    await user.click(screen.getByRole('button', { name: 'Remove Portraits' }));
    await save(user);
    expect(screen.getByRole('alert')).toHaveTextContent(
      'Add at least one theme.',
    );
    expect(writes(adapter)).toEqual([]);
  });

  it('lets themes be added and their number of photos only rise while entries are open', async () => {
    const adapter = serveContest(contests.open, {
      'PATCH /contests/4': () => contests.open,
    });
    renderPage();
    const user = userEvent.setup();
    await loaded();
    expect(
      screen.getByText(
        'Entries are open: you can add and rename themes and raise their number of photos, but not delete them or change whether they are a series.',
      ),
    ).toBeInTheDocument();
    expect(
      screen.queryByRole('button', { name: /^Remove/ }),
    ).not.toBeInTheDocument();
    const first = row('Theme Nature');
    expect(
      within(first).getByRole('checkbox', { name: 'Series' }),
    ).toBeDisabled();
    const photos = photosOf(first);
    expect(photos).toHaveAccessibleDescription(
      'Entries are open, so this can only rise.',
    );
    // A lower number goes back up to the stored one.
    await retype(user, photos, '1');
    await user.tab();
    expect(photos).toHaveValue('2');
    await user.click(photos);
    await user.keyboard('{ArrowUp}');

    // A new theme takes any number, and may be a series.
    await user.click(screen.getByRole('button', { name: 'Add theme' }));
    const added = row('New theme 1');
    expect(
      within(added).getByRole('checkbox', { name: 'Series' }),
    ).toBeEnabled();
    expect(photosOf(added)).not.toHaveAccessibleDescription();
    await user.type(titleOf(added), 'Night');
    await user.type(photosOf(added), '1');
    await save(user);

    await waitFor(() =>
      expect(writes(adapter)).toEqual([
        [
          'patch /contests/4',
          {
            themes: [
              { id: 2, title: 'Nature', max_photos: 3, is_series: false },
              { id: 3, title: 'Portraits', max_photos: 4, is_series: true },
              { title: 'Night', max_photos: 1, is_series: false },
            ],
          },
        ],
      ]),
    );
  });

  it.each(['judging', 'published'] as const)(
    'lets themes only be renamed once entries close (%s)',
    async (stage) => {
      const adapter = serveContest(contests[stage], {
        'PATCH /contests/4': () => ({
          ...contests[stage],
          themes: [nature, { ...portraits, title: 'Faces' }],
        }),
      });
      renderPage();
      const user = userEvent.setup();
      await loaded();
      expect(
        screen.getByText('Entries have closed, so themes can only be renamed.'),
      ).toBeInTheDocument();
      expect(rowNames()).toEqual(['Theme Nature', 'Theme Portraits']);
      expect(
        screen.queryByRole('button', { name: 'Add theme' }),
      ).not.toBeInTheDocument();
      expect(
        screen.queryByRole('button', { name: /^Remove/ }),
      ).not.toBeInTheDocument();
      const second = row('Theme Portraits');
      expect(photosOf(second)).toHaveAttribute('readonly');
      expect(photosOf(second)).toHaveAccessibleDescription(
        'Entries have closed, so this can no longer change.',
      );
      expect(
        within(second).getByRole('checkbox', { name: 'Series' }),
      ).toBeDisabled();

      await retype(user, titleOf(second), 'Faces');
      await save(user);
      await waitFor(() =>
        expect(rowNames()).toEqual(['Theme Nature', 'Theme Faces']),
      );
      expect(writes(adapter)).toEqual([
        [
          'patch /contests/4',
          {
            themes: [
              { id: 2, title: 'Nature', max_photos: 2, is_series: false },
              { id: 3, title: 'Faces', max_photos: 4, is_series: true },
            ],
          },
        ],
      ]);
    },
  );

  it('says there are no themes once none can be added', async () => {
    serveContest({ ...contests.judging, themes: [] });
    renderPage();
    await loaded();
    expect(screen.getByText('This contest has no themes.')).toBeInTheDocument();
    expect(screen.queryByRole('group')).not.toBeInTheDocument();
  });

  it("shows the server's refusal of a theme in the row that it sent at that place", async () => {
    serveContest(contests.upcoming, {
      'PATCH /contests/4': (config) => {
        throw httpError(config, 400, {
          themes: {
            // Nature is removed, so Portraits is the first theme sent.
            0: {
              max_photos: ['Ensure this value is less than or equal to 100.'],
              is_series: [
                'The contest has started, so whether the theme is a series can no longer change.',
              ],
            },
          },
        });
      },
    });
    renderPage();
    const user = userEvent.setup();
    await loaded();
    await user.click(screen.getByRole('button', { name: 'Remove Nature' }));
    const second = row('Theme Portraits');
    await user.click(within(second).getByRole('checkbox', { name: 'Series' }));
    await save(user);

    await waitFor(() =>
      expect(photosOf(second)).toHaveAccessibleDescription(
        'Ensure this value is less than or equal to 100.',
      ),
    );
    expect(within(second).getByRole('alert')).toHaveTextContent(
      'The contest has started, so whether the theme is a series can no longer change.',
    );
    expect(within(row('Theme Nature')).queryByRole('alert')).toBeNull();
    expect(screen.getAllByRole('alert').at(-1)).toHaveTextContent(
      'Fix the marked fields, then save again.',
    );
    // The changes stay to be saved again.
    expect(status()).toBe('2 unsaved changes · 1 theme will be deleted');
    // A field's error goes once the field changes.
    await retype(user, photosOf(second), '5');
    await user.tab();
    expect(photosOf(second)).not.toHaveAccessibleDescription();
  });

  it("shows the server's refusal of the whole list above the buttons", async () => {
    serveContest(contests.upcoming, {
      'PATCH /contests/4': (config) => {
        throw httpError(config, 400, {
          themes: [
            'The theme Nature has submissions, so it cannot be deleted.',
          ],
        });
      },
    });
    renderPage();
    const user = userEvent.setup();
    await loaded();
    await user.click(screen.getByRole('button', { name: 'Remove Nature' }));
    await save(user);

    expect(await screen.findByRole('alert')).toHaveTextContent(
      'The theme Nature has submissions, so it cannot be deleted.',
    );
    expect(
      screen.getByRole('button', { name: 'Undo removing Nature' }),
    ).toBeInTheDocument();
    await waitFor(() =>
      expect(
        screen.getByRole('button', { name: 'Save changes' }),
      ).not.toHaveAttribute('aria-disabled'),
    );
  });

  it('shows why another failure stopped the save', async () => {
    serveContest(contests.upcoming, {
      'PATCH /contests/4': (config) => {
        throw httpError(config, 500);
      },
    });
    renderPage();
    const user = userEvent.setup();
    await loaded();
    await user.type(titleOf(row('Theme Nature')), '!');
    await save(user);
    expect(await screen.findByRole('alert')).toHaveTextContent(
      'Request failed. Please try again.',
    );
    expect(titleOf(row('Theme Nature'))).toHaveValue('Nature!');
  });

  it('takes no changes to the themes while they are being saved', async () => {
    let answer: (() => void) | undefined;
    serveContest(contests.upcoming, {
      'PATCH /contests/4': () =>
        new Promise((resolve) => {
          answer = () => resolve(contests.upcoming);
        }),
    });
    renderPage();
    const user = userEvent.setup();
    await loaded();
    const title = titleOf(row('Theme Nature'));
    await user.type(title, '!');
    expect(title.closest('[inert]')).toBeNull();
    await save(user);
    await waitFor(() => expect(title.closest('[inert]')).not.toBeNull());
    answer?.();
    await waitFor(() =>
      expect(titleOf(row('Theme Nature')).closest('[inert]')).toBeNull(),
    );
  });

  it('sends the themes once while they are being saved', async () => {
    let answer: (() => void) | undefined;
    const adapter = serveContest(contests.upcoming, {
      'PATCH /contests/4': () =>
        new Promise((resolve) => {
          answer = () => resolve(contests.upcoming);
        }),
    });
    renderPage();
    const user = userEvent.setup();
    await loaded();
    await user.type(titleOf(row('Theme Nature')), '!');
    await save(user);
    const button = screen.getByRole('button', { name: 'Save changes' });
    await waitFor(() =>
      expect(button).toHaveAttribute('aria-disabled', 'true'),
    );
    await user.click(button);
    await user.type(titleOf(row('Theme Nature')), '{Enter}');
    expect(writes(adapter)).toHaveLength(1);
    answer?.();
    await waitFor(() => expect(button).not.toHaveAttribute('aria-disabled'));
    expect(writes(adapter)).toHaveLength(1);
  });

  it('asks before the page is left while a change is unsaved', async () => {
    serveContest(contests.upcoming);
    renderPage();
    const user = userEvent.setup();
    await loaded();
    expect(leaveAsks()).toBe(false);
    await user.type(titleOf(row('Theme Nature')), '!');
    expect(leaveAsks()).toBe(true);
    await user.click(screen.getByRole('button', { name: 'Discard' }));
    expect(leaveAsks()).toBe(false);
  });

  it('keeps unsaved rows across tabs', async () => {
    serveContest(contests.upcoming);
    renderPage();
    const user = userEvent.setup();
    await loaded();
    await user.type(titleOf(row('Theme Nature')), '!');
    await user.click(screen.getByRole('button', { name: 'Add theme' }));
    await user.type(titleOf(row('New theme 1')), 'Night');

    await user.click(screen.getByRole('link', { name: 'Details' }));
    expect(screen.queryByRole('group', { name: 'Theme Nature' })).toBeNull();
    await user.click(screen.getByRole('link', { name: 'Themes' }));
    expect(titleOf(row('Theme Nature'))).toHaveValue('Nature!');
    expect(titleOf(row('Theme Night'))).toHaveValue('Night');
    expect(status()).toBe('2 unsaved changes');
  });

  it("keeps unsaved rows through another tab's save", async () => {
    const adapter = serveContest(contests.upcoming, {
      // The server answers with new theme objects, as a real answer does.
      'PATCH /contests/4': () => ({
        ...structuredClone(contests.upcoming),
        title: 'Summer photographs',
      }),
    });
    renderPage();
    const user = userEvent.setup();
    await loaded();
    await user.type(titleOf(row('Theme Nature')), '!');

    await user.click(screen.getByRole('link', { name: 'Details' }));
    await retype(
      user,
      screen.getByRole('textbox', { name: 'Title' }),
      'Summer photographs',
    );
    await user.click(screen.getByRole('button', { name: 'Save' }));
    await screen.findByRole('heading', {
      level: 1,
      name: 'Edit: Summer photographs',
    });

    await user.click(screen.getByRole('link', { name: 'Themes' }));
    expect(titleOf(row('Theme Nature'))).toHaveValue('Nature!');
    expect(status()).toBe('1 unsaved change');
    await save(user);
    await waitFor(() =>
      expect(writes(adapter)).toEqual([
        ['patch /contests/4', { title: 'Summer photographs' }],
        [
          'patch /contests/4',
          {
            themes: [
              { id: 2, title: 'Nature!', max_photos: 2, is_series: false },
              { id: 3, title: 'Portraits', max_photos: 4, is_series: true },
            ],
          },
        ],
      ]),
    );
  });
});
