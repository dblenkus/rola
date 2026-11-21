import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent, { type UserEvent } from '@testing-library/user-event';
import type { InternalAxiosRequestConfig } from 'axios';
import { Provider } from 'react-redux';
import { MemoryRouter, Route, Routes } from 'react-router';
import { describe, expect, it } from 'vitest';
import AriaProviders from '../../../app/AriaProviders';
import { createAppStore } from '../../../app/store';
import type { Contest, ContestTheme, Theme } from '../../../shared/api/types';
import { httpError, serveApi, withStatus } from '../../../test/api';
import { contest } from '../../../test/fixtures';
import ManageContest from './ManageContest';

function renderPage(path = '/organizer/contests/4/themes') {
  const store = createAppStore();
  render(
    <Provider store={store}>
      <MemoryRouter initialEntries={[path]}>
        <AriaProviders>
          <Routes>
            <Route
              path="/organizer/contests/:contestId/:tab?"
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

// The theme as the theme endpoints answer it.
function stored(theme: Theme, changes: Partial<Theme> = {}): ContestTheme {
  return {
    ...theme,
    is_series: theme.is_series ?? false,
    contest: 4,
    modified: '2026-06-01T00:00:00Z',
    ...changes,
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
    .map(([config]) => [
      `${config.method} ${config.url}`,
      config.data === undefined ? undefined : body(config),
    ]);

const row = (name: string) => screen.getByRole('form', { name });

const loaded = () =>
  screen.findByRole('heading', { level: 2, name: /^Themes · / });

async function fillIn(
  user: UserEvent,
  form: HTMLElement,
  title: string,
  photos: string,
) {
  const titleField = within(form).getByRole('textbox', { name: 'Title' });
  await user.clear(titleField);
  await user.type(titleField, title);
  const photosField = within(form).getByRole('textbox', {
    name: 'Most photos per entrant',
  });
  await user.clear(photosField);
  await user.type(photosField, photos);
}

describe('manage contest themes', () => {
  it('lists the themes in a row each, and a row for a new one last', async () => {
    const adapter = serveContest(contests.upcoming);
    renderPage();
    await loaded();

    expect(screen.getAllByRole('heading', { level: 1 })).toHaveLength(1);
    expect(screen.getByRole('heading', { level: 2 })).toHaveTextContent(
      'Themes · 2',
    );
    const tabs = screen.getByRole('navigation', { name: 'Contest settings' });
    expect(
      within(tabs)
        .getAllByRole('link')
        .map((link) => [link.textContent, link.getAttribute('href')]),
    ).toEqual([
      ['Details', '/organizer/contests/4'],
      ['Themes', '/organizer/contests/4/themes'],
      ['Texts', '/organizer/contests/4/texts'],
    ]);
    expect(within(tabs).getByRole('link', { name: 'Themes' })).toHaveAttribute(
      'aria-current',
      'page',
    );
    expect(
      screen
        .getAllByRole('form')
        .map((form) => form.getAttribute('aria-label')),
    ).toEqual(['Theme Nature', 'Theme Portraits', 'New theme']);
    const second = row('Theme Portraits');
    expect(within(second).getByRole('textbox', { name: 'Title' })).toHaveValue(
      'Portraits',
    );
    expect(
      within(second).getByRole('textbox', { name: 'Most photos per entrant' }),
    ).toHaveValue('4');
    expect(
      within(second).getByRole('checkbox', { name: 'Series' }),
    ).toBeChecked();
    expect(
      within(row('New theme')).getByRole('textbox', { name: 'Title' }),
    ).toHaveValue('');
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
    expect(
      screen
        .getAllByRole('form')
        .map((form) => form.getAttribute('aria-label')),
    ).toEqual(['New theme']);
  });

  it('keeps the contest when the tab changes', async () => {
    const adapter = serveContest(contests.upcoming);
    const user = userEvent.setup();
    renderPage('/organizer/contests/4');
    await screen.findByRole('heading', { level: 2, name: 'Basics' });
    await user.click(screen.getByRole('link', { name: 'Themes' }));
    await loaded();
    await user.click(screen.getByRole('link', { name: 'Details' }));
    await screen.findByRole('heading', { level: 2, name: 'Basics' });
    expect(adapter).toHaveBeenCalledTimes(1);
  });

  it('adds a theme and empties the new row', async () => {
    const adapter = serveContest(contests.upcoming, {
      'POST /themes': () =>
        withStatus(201, {
          ...stored(nature),
          id: 9,
          // The server stores the title trimmed.
          title: 'Night',
          is_series: true,
          max_photos: 3,
        }),
    });
    const store = renderPage();
    const user = userEvent.setup();
    await loaded();
    const form = row('New theme');
    await fillIn(user, form, ' Night ', '3');
    await user.click(within(form).getByRole('checkbox', { name: 'Series' }));
    await user.click(within(form).getByRole('button', { name: 'Add theme' }));

    expect(
      await screen.findByRole('form', { name: 'Theme Night' }),
    ).toBeInTheDocument();
    expect(writes(adapter)).toEqual([
      [
        'post /themes',
        { title: ' Night ', max_photos: 3, is_series: true, contest: 4 },
      ],
    ]);
    expect(screen.getByRole('heading', { level: 2 })).toHaveTextContent(
      'Themes · 3',
    );
    expect(
      screen
        .getAllByRole('form')
        .map((each) => each.getAttribute('aria-label')),
    ).toEqual(['Theme Nature', 'Theme Portraits', 'Theme Night', 'New theme']);
    const added = row('Theme Night');
    expect(within(added).getByRole('textbox', { name: 'Title' })).toHaveValue(
      'Night',
    );
    expect(
      within(added).getByRole('checkbox', { name: 'Series' }),
    ).toBeChecked();
    const empty = row('New theme');
    expect(within(empty).getByRole('textbox', { name: 'Title' })).toHaveValue(
      '',
    );
    expect(
      within(empty).getByRole('textbox', { name: 'Most photos per entrant' }),
    ).toHaveValue('');
    expect(
      within(empty).getByRole('checkbox', { name: 'Series' }),
    ).not.toBeChecked();
    expect(store.getState().notifications).toMatchObject({
      severity: 'success',
      message: 'Night was added.',
    });
  });

  it('adds a theme with Enter in the number of photos', async () => {
    const adapter = serveContest(contests.upcoming, {
      'POST /themes': () =>
        withStatus(201, { ...stored(nature), id: 9, title: 'Night' }),
    });
    renderPage();
    const user = userEvent.setup();
    await loaded();
    await fillIn(user, row('New theme'), 'Night', '5{Enter}');
    await screen.findByRole('form', { name: 'Theme Night' });
    expect(writes(adapter)).toEqual([
      [
        'post /themes',
        { title: 'Night', max_photos: 5, is_series: false, contest: 4 },
      ],
    ]);
  });

  it('keeps what is typed in the new row while a theme is being added', async () => {
    let answer: (() => void) | undefined;
    const adapter = serveContest(contests.upcoming, {
      'POST /themes': () =>
        new Promise((resolve) => {
          answer = () =>
            resolve(
              withStatus(201, {
                ...stored(nature),
                id: 9,
                title: 'Night',
                max_photos: 3,
              }),
            );
        }),
    });
    renderPage();
    const user = userEvent.setup();
    await loaded();
    const form = row('New theme');
    await fillIn(user, form, 'Night', '3');
    await user.click(within(form).getByRole('button', { name: 'Add theme' }));
    await waitFor(() => expect(answer).toBeDefined());
    // The next theme's title, typed before the answer arrives.
    const title = within(form).getByRole('textbox', { name: 'Title' });
    await user.clear(title);
    await user.type(title, 'Dawn');
    answer?.();

    await screen.findByRole('form', { name: 'Theme Night' });
    expect(row('New theme')).toBe(form);
    expect(title).toHaveValue('Dawn');
    expect(
      within(form).getByRole('textbox', { name: 'Most photos per entrant' }),
    ).toHaveValue('');
    expect(writes(adapter)).toEqual([
      [
        'post /themes',
        { title: 'Night', max_photos: 3, is_series: false, contest: 4 },
      ],
    ]);
  });

  it('asks for a title and a number of photos before it adds a theme', async () => {
    const adapter = serveContest(contests.upcoming);
    renderPage();
    const user = userEvent.setup();
    await loaded();
    const form = row('New theme');
    await user.click(within(form).getByRole('button', { name: 'Add theme' }));

    expect(
      within(form).getByRole('textbox', { name: 'Title' }),
    ).toHaveAccessibleDescription('Enter a title.');
    expect(
      within(form).getByRole('textbox', { name: 'Most photos per entrant' }),
    ).toHaveAccessibleDescription('Enter a number of photos.');
    expect(within(form).getByRole('alert')).toHaveTextContent(
      'Fix the marked fields, then save again.',
    );
    expect(writes(adapter)).toEqual([]);
  });

  it('keeps a typed number of photos within 1 and 100', async () => {
    serveContest(contests.upcoming);
    renderPage();
    const user = userEvent.setup();
    await loaded();
    const photos = within(row('Theme Nature')).getByRole('textbox', {
      name: 'Most photos per entrant',
    });
    await user.clear(photos);
    await user.type(photos, '0');
    await user.tab();
    expect(photos).toHaveValue('1');
    await user.clear(photos);
    await user.type(photos, '250');
    await user.tab();
    expect(photos).toHaveValue('100');
  });

  it('sends only the changed fields of a theme and takes the stored theme', async () => {
    const adapter = serveContest(contests.upcoming, {
      'PATCH /themes/2': () =>
        stored(nature, { title: 'Wild nature', max_photos: 6 }),
    });
    const store = renderPage();
    const user = userEvent.setup();
    await loaded();
    const form = row('Theme Nature');
    await fillIn(user, form, 'Wild nature ', '6');
    await user.click(within(form).getByRole('button', { name: 'Save' }));

    const saved = await screen.findByRole('form', {
      name: 'Theme Wild nature',
    });
    expect(writes(adapter)).toEqual([
      ['patch /themes/2', { title: 'Wild nature ', max_photos: 6 }],
    ]);
    expect(within(saved).getByRole('textbox', { name: 'Title' })).toHaveValue(
      'Wild nature',
    );
    expect(store.getState().notifications).toMatchObject({
      severity: 'success',
      message: 'Changes to Wild nature were saved.',
    });

    // The stored theme is now the one the row compares with.
    await user.click(within(saved).getByRole('button', { name: 'Save' }));
    expect(within(saved).getByRole('alert')).toHaveTextContent(
      'Nothing has changed, so there is nothing to save.',
    );
    expect(writes(adapter)).toHaveLength(1);
  });

  it('keeps a change made to a theme while its save is under way', async () => {
    let answer: (() => void) | undefined;
    const adapter = serveContest(contests.upcoming, {
      // The first save waits for the test to answer it.
      'PATCH /themes/2': () =>
        answer === undefined
          ? new Promise((resolve) => {
              answer = () => resolve(stored(nature, { title: 'Wild nature' }));
            })
          : stored(nature, { title: 'Wild nature', max_photos: 5 }),
    });
    renderPage();
    const user = userEvent.setup();
    await loaded();
    const form = row('Theme Nature');
    const title = within(form).getByRole('textbox', { name: 'Title' });
    await user.clear(title);
    await user.type(title, 'Wild nature');
    await user.click(within(form).getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(answer).toBeDefined());
    const photos = within(form).getByRole('textbox', {
      name: 'Most photos per entrant',
    });
    await user.clear(photos);
    await user.type(photos, '5');
    answer?.();

    await screen.findByRole('form', { name: 'Theme Wild nature' });
    expect(title).toHaveValue('Wild nature');
    expect(photos).toHaveValue('5');
    // The later change is still to be saved.
    await user.click(within(form).getByRole('button', { name: 'Save' }));
    await waitFor(() =>
      expect(writes(adapter)).toEqual([
        ['patch /themes/2', { title: 'Wild nature' }],
        ['patch /themes/2', { max_photos: 5 }],
      ]),
    );
  });

  it('deletes a theme once the deletion is confirmed', async () => {
    const adapter = serveContest(contests.upcoming, {
      'DELETE /themes/2': () => withStatus(204, ''),
    });
    const store = renderPage();
    const user = userEvent.setup();
    await loaded();
    await user.click(
      within(row('Theme Nature')).getByRole('button', { name: 'Delete' }),
    );
    const dialog = await screen.findByRole('dialog', {
      name: 'Delete Nature?',
    });
    await user.click(within(dialog).getByRole('button', { name: 'No' }));
    await waitFor(() =>
      expect(screen.queryByRole('dialog')).not.toBeInTheDocument(),
    );
    expect(writes(adapter)).toEqual([]);

    await user.click(
      within(row('Theme Nature')).getByRole('button', { name: 'Delete' }),
    );
    await user.click(
      within(
        await screen.findByRole('dialog', { name: 'Delete Nature?' }),
      ).getByRole('button', { name: 'Yes' }),
    );

    await waitFor(() =>
      expect(
        screen.queryByRole('form', { name: 'Theme Nature' }),
      ).not.toBeInTheDocument(),
    );
    expect(writes(adapter)).toEqual([['delete /themes/2', undefined]]);
    expect(screen.getByRole('heading', { level: 2 })).toHaveTextContent(
      'Themes · 1',
    );
    expect(store.getState().notifications).toMatchObject({
      severity: 'success',
      message: 'Nature was deleted.',
    });
  });

  it('lets themes be added and their number of photos only rise while entries are open', async () => {
    const adapter = serveContest(contests.open, {
      'PATCH /themes/2': () => stored(nature, { max_photos: 3 }),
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
      screen.queryByRole('button', { name: 'Delete' }),
    ).not.toBeInTheDocument();
    const form = row('Theme Nature');
    expect(
      within(form).getByRole('checkbox', { name: 'Series' }),
    ).toBeDisabled();
    const photos = within(form).getByRole('textbox', {
      name: 'Most photos per entrant',
    });
    expect(photos).toHaveAccessibleDescription(
      'Entries are open, so this can only rise.',
    );
    expect(photos).not.toHaveAttribute('readonly');
    // A lower number goes back up to the stored one.
    await user.clear(photos);
    await user.type(photos, '1');
    await user.tab();
    expect(photos).toHaveValue('2');
    await user.click(photos);
    await user.keyboard('{ArrowUp}');
    await user.click(within(form).getByRole('button', { name: 'Save' }));
    await waitFor(() =>
      expect(writes(adapter)).toEqual([['patch /themes/2', { max_photos: 3 }]]),
    );

    // A new theme takes any number, and may be a series.
    const added = row('New theme');
    expect(
      within(added).getByRole('checkbox', { name: 'Series' }),
    ).toBeEnabled();
    expect(
      within(added).getByRole('textbox', { name: 'Most photos per entrant' }),
    ).not.toHaveAccessibleDescription();
  });

  it.each(['judging', 'published'] as const)(
    'lets themes only be renamed once entries close (%s)',
    async (stage) => {
      const adapter = serveContest(contests[stage], {
        'PATCH /themes/3': () => stored(portraits, { title: 'Faces' }),
      });
      renderPage();
      const user = userEvent.setup();
      await loaded();
      expect(
        screen.getByText('Entries have closed, so themes can only be renamed.'),
      ).toBeInTheDocument();
      expect(
        screen
          .getAllByRole('form')
          .map((form) => form.getAttribute('aria-label')),
      ).toEqual(['Theme Nature', 'Theme Portraits']);
      expect(
        screen.queryByRole('button', { name: 'Delete' }),
      ).not.toBeInTheDocument();
      const form = row('Theme Portraits');
      const photos = within(form).getByRole('textbox', {
        name: 'Most photos per entrant',
      });
      expect(photos).toHaveAttribute('readonly');
      expect(photos).toHaveAccessibleDescription(
        'Entries have closed, so this can no longer change.',
      );
      expect(
        within(form).getByRole('checkbox', { name: 'Series' }),
      ).toBeDisabled();

      const title = within(form).getByRole('textbox', { name: 'Title' });
      await user.clear(title);
      await user.type(title, 'Faces');
      await user.click(within(form).getByRole('button', { name: 'Save' }));
      await screen.findByRole('form', { name: 'Theme Faces' });
      expect(writes(adapter)).toEqual([
        ['patch /themes/3', { title: 'Faces' }],
      ]);
    },
  );

  it('says there are no themes once none can be added', async () => {
    serveContest({ ...contests.judging, themes: [] });
    renderPage();
    await loaded();
    expect(screen.getByText('This contest has no themes.')).toBeInTheDocument();
    expect(screen.queryByRole('form')).not.toBeInTheDocument();
  });

  it("shows the server's reason for refusing to add a theme", async () => {
    serveContest(contests.open, {
      'POST /themes': (config) => {
        throw httpError(config, 403, {
          detail: 'Entries have closed, so the contest can get no new themes.',
        });
      },
    });
    renderPage();
    const user = userEvent.setup();
    await loaded();
    const form = row('New theme');
    await fillIn(user, form, 'Night', '3');
    await user.click(within(form).getByRole('button', { name: 'Add theme' }));
    expect(await within(form).findByRole('alert')).toHaveTextContent(
      'Entries have closed, so the contest can get no new themes.',
    );
    // What was typed stays to be sent again.
    expect(within(form).getByRole('textbox', { name: 'Title' })).toHaveValue(
      'Night',
    );
    await waitFor(() =>
      expect(
        within(form).getByRole('button', { name: 'Add theme' }),
      ).not.toHaveAttribute('aria-disabled'),
    );
  });

  it("shows the server's reason for refusing to delete a theme in its row", async () => {
    serveContest(contests.upcoming, {
      'DELETE /themes/2': (config) => {
        throw httpError(config, 403, {
          detail: 'The theme has submissions, so it cannot be deleted.',
        });
      },
    });
    renderPage();
    const user = userEvent.setup();
    await loaded();
    const form = row('Theme Nature');
    await user.click(within(form).getByRole('button', { name: 'Delete' }));
    await user.click(
      within(
        await screen.findByRole('dialog', { name: 'Delete Nature?' }),
      ).getByRole('button', { name: 'Yes' }),
    );
    expect(await within(form).findByRole('alert')).toHaveTextContent(
      'The theme has submissions, so it cannot be deleted.',
    );
    expect(row('Theme Nature')).toBe(form);
    expect(screen.getByRole('heading', { level: 2 })).toHaveTextContent(
      'Themes · 2',
    );
  });

  it("shows the server's refusals in the row that sent them", async () => {
    serveContest(contests.upcoming, {
      'PATCH /themes/3': (config) => {
        throw httpError(config, 400, {
          max_photos: ['Ensure this value is less than or equal to 100.'],
          is_series: [
            'The contest has started, so whether the theme is a series can no longer change.',
          ],
          contest: ['A theme cannot move to another contest.'],
        });
      },
    });
    renderPage();
    const user = userEvent.setup();
    await loaded();
    const form = row('Theme Portraits');
    await user.click(within(form).getByRole('checkbox', { name: 'Series' }));
    await user.click(within(form).getByRole('button', { name: 'Save' }));

    expect(
      await within(form).findByText(
        'Ensure this value is less than or equal to 100.',
      ),
    ).toBeInTheDocument();
    expect(
      within(form).getByRole('textbox', { name: 'Most photos per entrant' }),
    ).toHaveAccessibleDescription(
      'Ensure this value is less than or equal to 100.',
    );
    expect(
      within(form)
        .getAllByRole('alert')
        .map((alert) => alert.textContent),
    ).toEqual([
      'Fix the marked fields, then save again.',
      'The contest has started, so whether the theme is a series can no longer change. A theme cannot move to another contest.',
    ]);
    expect(within(row('Theme Nature')).queryByRole('alert')).toBeNull();
    expect(within(row('New theme')).queryByRole('alert')).toBeNull();
  });

  it('shows why another failure stopped a save', async () => {
    serveContest(contests.upcoming, {
      'PATCH /themes/2': (config) => {
        throw httpError(config, 500);
      },
    });
    renderPage();
    const user = userEvent.setup();
    await loaded();
    const form = row('Theme Nature');
    await user.type(within(form).getByRole('textbox', { name: 'Title' }), '!');
    await user.click(within(form).getByRole('button', { name: 'Save' }));
    expect(await within(form).findByRole('alert')).toHaveTextContent(
      'Request failed. Please try again.',
    );
  });
});
