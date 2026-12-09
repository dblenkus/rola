import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent, { type UserEvent } from '@testing-library/user-event';
import type { ReactNode } from 'react';
import { Provider } from 'react-redux';
import { Link, MemoryRouter, Route, Routes } from 'react-router';
import { describe, expect, it } from 'vitest';
import AriaProviders from '../../../app/AriaProviders';
import { createAppStore } from '../../../app/store';
import type { Contest } from '../../../shared/api/types';
import { httpError, serveApi } from '../../../test/api';
import { contest } from '../../../test/fixtures';
import { expectFailedPage } from '../../../test/pages';
import ManageContest from './ManageContest';

// `beside` renders next to the page, inside the router, such as a link to
// another contest.
function renderPage(path = '/organizer/contests/4/edit', beside?: ReactNode) {
  const store = createAppStore();
  render(
    <Provider store={store}>
      <MemoryRouter initialEntries={[path]}>
        <AriaProviders>
          {beside}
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
const minute = 60_000;
// Whole minutes, as the form stores them: the date-time field keeps a
// stored moment's seconds when its other segments change.
const daysFromNow = (days: number) =>
  new Date(
    Math.floor((Date.now() + days * day) / minute) * minute,
  ).toISOString();

// The contest 4 in each stage, by its dates around now.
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
  };
}

// Answers the page's load of the contest with the given one.
function serveContest(
  stored: Contest,
  handlers: Parameters<typeof serveApi>[0] = {},
) {
  return serveApi({ 'GET /contests/4': () => stored, ...handlers });
}

const pad = (value: number) => String(value).padStart(2, '0');

// Types the moment, in the local time zone, over the date-time field with
// the label. English orders the segments day, month, year, hour, minute.
async function typeMoment(
  user: UserEvent,
  label: string,
  moment: Date,
): Promise<void> {
  const group = screen.getByRole('group', { name: label });
  const [first] = within(group).getAllByRole('spinbutton');
  if (!first) throw new Error(`${label} has no segments`);
  await user.click(first);
  await user.keyboard(
    pad(moment.getDate()) +
      pad(moment.getMonth() + 1) +
      String(moment.getFullYear()) +
      pad(moment.getHours()) +
      pad(moment.getMinutes()),
  );
}

function expectReadOnly(label: string, reason: string): void {
  const group = screen.getByRole('group', { name: label });
  for (const segment of within(group).getAllByRole('spinbutton')) {
    expect(segment).toHaveAttribute('aria-readonly', 'true');
  }
  expect(group).toHaveAccessibleDescription(expect.stringContaining(reason));
}

function expectEditable(label: string): void {
  const group = screen.getByRole('group', { name: label });
  for (const segment of within(group).getAllByRole('spinbutton')) {
    expect(segment).not.toHaveAttribute('aria-readonly');
  }
}

const entrantBoxes = [
  'Require the date of birth',
  'Ask for a photo club',
  'Ask for a school',
];

const save = (user: UserEvent) =>
  user.click(screen.getByRole('button', { name: 'Save' }));

const patches = (adapter: ReturnType<typeof serveApi>) =>
  adapter.mock.calls
    .filter(([config]) => config.method === 'patch')
    .map(([config]): unknown => JSON.parse(String(config.data)));

const loaded = () =>
  screen.findByRole('heading', { level: 1, name: 'Edit: Spring photographs' });

const openTab = (user: UserEvent, name: string) =>
  user.click(screen.getByRole('link', { name }));

// Whether the browser would ask before it leaves the page.
function leaveAsks(): boolean {
  const event = new Event('beforeunload', { cancelable: true });
  window.dispatchEvent(event);
  return event.defaultPrevented;
}

describe('manage contest', () => {
  it('loads the managed contest with its stage, links and details', async () => {
    const adapter = serveContest(contests.open);
    renderPage();
    await loaded();

    expect(screen.getAllByRole('heading', { level: 1 })).toHaveLength(1);
    expect(document.title).toBe('Edit: Spring photographs · Rola');
    expect(
      adapter.mock.calls.map(([config]) => [config.url, config.params]),
    ).toEqual([['/contests/4', { managed: true }]]);
    expect(screen.getByText('Open for entries')).toHaveClass('rl-stage-chip');
    const publicPage = screen.getByRole('link', {
      name: 'View the public page (opens in a new tab)',
    });
    expect(publicPage).toHaveAttribute('href', '/contest/4/details');
    expect(publicPage).toHaveAttribute('target', '_blank');
    expect(
      screen.getByRole('link', { name: 'Back to overview' }),
    ).toHaveAttribute('href', '/organizer/contests/4');
    const tabs = screen.getByRole('navigation', { name: 'Contest settings' });
    expect(
      within(tabs)
        .getAllByRole('link')
        .map((link) => [link.textContent, link.getAttribute('href')]),
    ).toEqual([
      ['Details', '/organizer/contests/4/edit'],
      ['Themes', '/organizer/contests/4/edit/themes'],
      ['Texts', '/organizer/contests/4/edit/texts'],
    ]);
    expect(within(tabs).getByRole('link', { name: 'Details' })).toHaveAttribute(
      'aria-current',
      'page',
    );
    expect(
      screen.getAllByRole('heading', { level: 2 }).map((h) => h.textContent),
    ).toEqual(['Basics', 'Dates', 'Entrant details', 'Photographs']);
    expect(screen.getByRole('textbox', { name: 'Title' })).toHaveValue(
      'Spring photographs',
    );
    expect(screen.getByRole('textbox', { name: 'Description' })).toHaveValue(
      contest.description,
    );
  });

  it('inverts the stage chip once the results are published', async () => {
    serveContest(contests.published);
    renderPage();
    await loaded();
    expect(
      screen.getByText('Results published', { selector: '.rl-stage-chip' }),
    ).toHaveClass('rl-stage-chip--final');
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

  it('shows why the contest did not load', async () => {
    serveApi({
      'GET /contests/4': (config) => {
        throw httpError(config, 500);
      },
    });
    renderPage();
    await expectFailedPage(
      'Manage contest',
      'Request failed. Please try again.',
    );
  });

  it('loads another contest from the start when the route changes to it', async () => {
    let answerSecond: (stored: Contest) => void = () => {
      throw new Error('The second contest was not requested');
    };
    const adapter = serveApi({
      'GET /contests/4': () => contests.upcoming,
      'GET /contests/5': () =>
        new Promise<Contest>((resolve) => {
          answerSecond = resolve;
        }),
      'PATCH /contests/5': () => ({
        ...contests.upcoming,
        id: 5,
        title: 'Autumn photographs!',
      }),
    });
    renderPage(
      '/organizer/contests/4/edit',
      <Link to="/organizer/contests/5/edit">Next contest</Link>,
    );
    const user = userEvent.setup();
    await loaded();
    await user.type(screen.getByRole('textbox', { name: 'Title' }), '!');
    await user.click(screen.getByRole('link', { name: 'Next contest' }));

    // Nothing of the first contest stays while the second loads.
    expect(await screen.findByRole('progressbar')).toBeInTheDocument();
    expect(
      screen.queryByRole('heading', { name: 'Edit: Spring photographs' }),
    ).not.toBeInTheDocument();
    expect(
      screen.queryByRole('textbox', { name: 'Title' }),
    ).not.toBeInTheDocument();

    answerSecond({ ...contests.upcoming, id: 5, title: 'Autumn photographs' });
    await screen.findByRole('heading', {
      level: 1,
      name: 'Edit: Autumn photographs',
    });
    const title = screen.getByRole('textbox', { name: 'Title' });
    expect(title).toHaveValue('Autumn photographs');
    await user.type(title, '!');
    await save(user);
    await screen.findByRole('heading', {
      level: 1,
      name: 'Edit: Autumn photographs!',
    });
    expect(
      adapter.mock.calls
        .filter(([config]) => config.method === 'patch')
        .map(([config]) => config.url),
    ).toEqual(['/contests/5']);
  });

  it('is not found at a tab it does not have', () => {
    const adapter = serveApi({});
    renderPage('/organizer/contests/4/edit/details');
    const headings = screen.getAllByRole('heading', { level: 1 });
    expect(headings).toHaveLength(1);
    expect(headings[0]).toHaveTextContent('Page not found');
    expect(adapter).not.toHaveBeenCalled();
  });

  it('sends only the changed fields and takes the stored contest', async () => {
    const end = new Date(Date.now() + 25 * day);
    end.setHours(18, 30, 0, 0);
    const adapter = serveContest(contests.open, {
      'PATCH /contests/4': () => ({
        ...contests.open,
        title: 'Summer photographs',
        end_date: end.toISOString(),
        modified: '2026-06-01T00:00:00Z',
      }),
    });
    const store = renderPage();
    const user = userEvent.setup();
    await loaded();
    const title = screen.getByRole('textbox', { name: 'Title' });
    await user.clear(title);
    // The server trims the title; the form shows what it stored.
    await user.type(title, ' Summer photographs ');
    await typeMoment(user, 'Entries close', end);
    await save(user);

    expect(
      await screen.findByRole('heading', {
        level: 1,
        name: 'Edit: Summer photographs',
      }),
    ).toBeInTheDocument();
    expect(patches(adapter)).toEqual([
      { title: ' Summer photographs ', end_date: end.toISOString() },
    ]);
    expect(title).toHaveValue('Summer photographs');
    expect(store.getState().notifications).toMatchObject({
      severity: 'success',
      message: 'Changes to Summer photographs were saved.',
    });
    await waitFor(() =>
      expect(document.title).toBe('Edit: Summer photographs · Rola'),
    );
    expect(screen.getByRole('button', { name: 'Save' })).not.toHaveAttribute(
      'aria-disabled',
    );

    // The stored contest is now the one the form compares with.
    await save(user);
    expect(patches(adapter)).toHaveLength(1);
    expect(screen.getByRole('alert')).toHaveTextContent(
      'Nothing has changed, so there is nothing to save.',
    );
  });

  it('keeps the changes made while a save is under way', async () => {
    let answer: (stored: Contest) => void = () => {
      throw new Error('The save was not sent');
    };
    const adapter = serveContest(contests.upcoming, {
      'PATCH /contests/4': () =>
        new Promise<Contest>((resolve) => {
          answer = resolve;
        }),
    });
    renderPage();
    const user = userEvent.setup();
    await loaded();
    const title = screen.getByRole('textbox', { name: 'Title' });
    const description = screen.getByRole('textbox', { name: 'Description' });
    await user.type(title, '!');
    await save(user);
    await waitFor(() =>
      expect(patches(adapter)).toEqual([{ title: 'Spring photographs!' }]),
    );
    await user.type(description, ' More.');
    await user.click(
      screen.getByRole('checkbox', { name: 'Ask for a school' }),
    );

    expect(description).toHaveValue(`${contest.description} More.`);
    // The server stores the title as sent and keeps the rest as it was.
    answer({ ...contests.upcoming, title: 'Spring photographs!' });
    await screen.findByRole('heading', {
      level: 1,
      name: 'Edit: Spring photographs!',
    });
    expect(title).toHaveValue('Spring photographs!');
    expect(description).toHaveValue(`${contest.description} More.`);
    expect(
      screen.getByRole('checkbox', { name: 'Ask for a school' }),
    ).toBeChecked();

    // What changed during the save is still unsaved, and goes with the next.
    await save(user);
    await waitFor(() =>
      expect(patches(adapter)).toEqual([
        { title: 'Spring photographs!' },
        { description: `${contest.description} More.`, school_visible: true },
      ]),
    );
  });

  it('takes what the server stored of a field unchanged since the save', async () => {
    let answer: (stored: Contest) => void = () => {
      throw new Error('The save was not sent');
    };
    const adapter = serveContest(contests.upcoming, {
      'PATCH /contests/4': () =>
        new Promise<Contest>((resolve) => {
          answer = resolve;
        }),
    });
    renderPage();
    const user = userEvent.setup();
    await loaded();
    const title = screen.getByRole('textbox', { name: 'Title' });
    const description = screen.getByRole('textbox', { name: 'Description' });
    await user.clear(title);
    await user.type(title, ' Summer ');
    await user.type(description, ' More.');
    await save(user);
    await waitFor(() => expect(patches(adapter)).toHaveLength(1));
    // Typed and then undone during the save: no later change.
    await user.type(description, 'X{Backspace}');

    answer({
      ...contests.upcoming,
      title: 'Summer',
      description: `${contest.description} More, sanitized.`,
    });
    await screen.findByRole('heading', { level: 1, name: 'Edit: Summer' });
    expect(title).toHaveValue('Summer');
    expect(description).toHaveValue(`${contest.description} More, sanitized.`);
  });

  it('sends nothing when nothing has changed', async () => {
    const adapter = serveContest(contests.upcoming);
    renderPage();
    const user = userEvent.setup();
    await loaded();
    await save(user);
    expect(screen.getByRole('alert')).toHaveTextContent(
      'Nothing has changed, so there is nothing to save.',
    );
    expect(patches(adapter)).toEqual([]);

    await user.type(screen.getByRole('textbox', { name: 'Title' }), '!');
    expect(screen.queryByRole('alert')).not.toBeInTheDocument();
  });

  it('lets every value change before the contest starts', async () => {
    serveContest(contests.upcoming);
    renderPage();
    await loaded();
    for (const label of [
      'Entries open',
      'Entries close',
      'Results published',
    ]) {
      expectEditable(label);
    }
    for (const name of entrantBoxes) {
      expect(screen.getByRole('checkbox', { name })).toBeEnabled();
    }
    expect(screen.queryByText(/can no longer change/)).not.toBeInTheDocument();
  });

  it('keeps the start and the entrant details once entries are open', async () => {
    serveContest({ ...contests.open, club_visible: true });
    renderPage();
    await loaded();
    expectReadOnly(
      'Entries open',
      'Entries have opened, so this can no longer change.',
    );
    expectEditable('Entries close');
    expectEditable('Results published');
    const entrants = screen.getByRole('region', { name: 'Entrant details' });
    expect(entrants).toHaveTextContent(
      'The contest has started, so what it asks of entrants can no longer change.',
    );
    for (const name of [...entrantBoxes, 'Require a photo club']) {
      expect(screen.getByRole('checkbox', { name })).toBeDisabled();
    }
    expect(
      screen.getByRole('checkbox', { name: 'Ask for a photo club' }),
    ).toBeChecked();
  });

  it('keeps every date but the results once entries close', async () => {
    serveContest(contests.judging);
    renderPage();
    await loaded();
    expectReadOnly(
      'Entries open',
      'Entries have opened, so this can no longer change.',
    );
    expectReadOnly(
      'Entries close',
      'Entries have closed, so this can no longer change.',
    );
    expectEditable('Results published');
  });

  it('keeps every date once the results are published, but not the texts', async () => {
    const adapter = serveContest(contests.published, {
      'PATCH /contests/4': () => contests.published,
    });
    renderPage();
    const user = userEvent.setup();
    await loaded();
    expectReadOnly(
      'Results published',
      'The results are published, so this can no longer change.',
    );
    expectReadOnly(
      'Entries close',
      'Entries have closed, so this can no longer change.',
    );
    await user.type(
      screen.getByRole('textbox', { name: 'Description' }),
      ' More.',
    );
    await save(user);
    await waitFor(() =>
      expect(patches(adapter)).toEqual([
        { description: `${contest.description} More.` },
      ]),
    );
  });

  it('requires a detail only once it is asked for', async () => {
    const adapter = serveContest(contests.upcoming, {
      'PATCH /contests/4': () => contests.upcoming,
    });
    renderPage();
    const user = userEvent.setup();
    await loaded();
    const asked = screen.getByRole('checkbox', { name: 'Ask for a school' });
    const required = screen.getByRole('checkbox', { name: 'Require a school' });
    expect(required).toBeDisabled();
    await user.click(asked);
    await user.click(required);
    expect(required).toBeChecked();
    await user.click(asked);
    expect(required).not.toBeChecked();
    expect(required).toBeDisabled();
    await user.click(asked);
    await save(user);
    await waitFor(() =>
      expect(patches(adapter)).toEqual([{ school_visible: true }]),
    );
  });

  it('sends a changed start that has passed, so that entries open at once', async () => {
    const adapter = serveContest(contests.upcoming, {
      'PATCH /contests/4': (config) => ({
        ...contests.upcoming,
        ...JSON.parse(String(config.data)),
      }),
    });
    renderPage();
    const user = userEvent.setup();
    await loaded();
    const opened = new Date(2020, 0, 1, 0, 0);
    await typeMoment(user, 'Entries open', opened);
    await save(user);
    await waitFor(() =>
      expect(patches(adapter)).toEqual([{ start_date: opened.toISOString() }]),
    );
  });

  it('refuses a changed date that is not in the future', async () => {
    const adapter = serveContest(contests.open);
    renderPage();
    const user = userEvent.setup();
    await loaded();
    await typeMoment(user, 'Entries close', new Date(2020, 0, 1, 8, 0));
    await save(user);
    expect(
      screen.getByRole('group', { name: 'Entries close' }),
    ).toHaveAccessibleDescription(
      expect.stringContaining('Choose a moment in the future.'),
    );
    expect(patches(adapter)).toEqual([]);
  });

  it('refuses a changed date out of order with an unchanged one', async () => {
    const adapter = serveContest(contests.open);
    renderPage();
    const user = userEvent.setup();
    await loaded();
    const late = new Date(Date.now() + 35 * day);
    late.setHours(12, 0, 0, 0);
    await typeMoment(user, 'Entries close', late);
    await save(user);
    expect(
      screen.getByRole('group', { name: 'Entries close' }),
    ).toHaveAccessibleDescription(
      expect.stringContaining(
        'Entries must close by the time results are published.',
      ),
    );
    expect(patches(adapter)).toEqual([]);
  });

  it("shows the server's refusals at their fields", async () => {
    serveContest(contests.upcoming, {
      'PATCH /contests/4': (config) => {
        throw httpError(config, 400, {
          start_date: [
            'The contest has started, so its start date can no longer change.',
          ],
          date_of_birth_required: [
            'The contest has started, so what it asks of entrants can no longer change.',
          ],
          notice_html: ['Ensure this field has no more than 50000 characters.'],
        });
      },
    });
    renderPage();
    const user = userEvent.setup();
    await loaded();
    const start = new Date(Date.now() + 12 * day);
    start.setHours(9, 0, 0, 0);
    await typeMoment(user, 'Entries open', start);
    await user.click(
      screen.getByRole('checkbox', { name: 'Require the date of birth' }),
    );
    await save(user);

    expect(
      await screen.findByText(
        'The contest has started, so its start date can no longer change.',
      ),
    ).toBeInTheDocument();
    expect(
      screen.getByRole('group', { name: 'Entries open' }),
    ).toHaveAccessibleDescription(
      expect.stringContaining(
        'The contest has started, so its start date can no longer change.',
      ),
    );
    const entrants = screen.getByRole('region', { name: 'Entrant details' });
    expect(within(entrants).getByRole('alert')).toHaveTextContent(
      'The contest has started, so what it asks of entrants can no longer change.',
    );
    expect(
      screen
        .getAllByRole('alert')
        .map((alert) => alert.textContent)
        .filter(
          (text) =>
            text === 'Ensure this field has no more than 50000 characters.',
        ),
    ).toHaveLength(1);
    // The page keeps the contest as it was stored.
    expect(screen.getByRole('heading', { level: 1 })).toHaveTextContent(
      'Edit: Spring photographs',
    );
  });

  it('shows why another failure stopped the save', async () => {
    serveContest(contests.upcoming, {
      'PATCH /contests/4': (config) => {
        throw httpError(config, 403, { detail: 'Forbidden' });
      },
    });
    renderPage();
    const user = userEvent.setup();
    await loaded();
    await user.type(screen.getByRole('textbox', { name: 'Title' }), '!');
    await save(user);
    expect(await screen.findByRole('alert')).toHaveTextContent(
      'You do not have permission to perform this action.',
    );
    await waitFor(() =>
      expect(screen.getByRole('button', { name: 'Save' })).not.toHaveAttribute(
        'aria-disabled',
      ),
    );
  });

  it('shows only the open tab and keeps an unsaved change across tabs', async () => {
    const adapter = serveContest(contests.upcoming);
    renderPage();
    const user = userEvent.setup();
    await loaded();
    await user.type(screen.getByRole('textbox', { name: 'Title' }), '!');

    await openTab(user, 'Themes');
    expect(
      screen.getByRole('heading', { level: 2, name: /^Themes · / }),
    ).toBeInTheDocument();
    expect(
      screen.queryByRole('heading', { level: 2, name: 'Basics' }),
    ).not.toBeInTheDocument();
    expect(
      screen.queryByRole('textbox', { name: 'Description' }),
    ).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Save' })).toBeNull();
    // The hidden tabs take no focus either.
    for (let step = 0; step < 30; step += 1) {
      await user.tab();
      expect(document.activeElement?.closest('[hidden]')).toBeNull();
    }

    await openTab(user, 'Details');
    expect(screen.getByRole('textbox', { name: 'Title' })).toHaveValue(
      'Spring photographs!',
    );
    expect(adapter).toHaveBeenCalledTimes(1);
  });

  it("keeps an unsaved change through another tab's save", async () => {
    const adapter = serveContest(contests.upcoming, {
      'PATCH /contests/4': () => ({
        ...contests.upcoming,
        notice_html: '<p>Bring a tripod.</p>',
      }),
    });
    renderPage();
    const user = userEvent.setup();
    await loaded();
    const description = screen.getByRole('textbox', { name: 'Description' });
    await user.type(description, ' More.');

    await openTab(user, 'Texts');
    const notice = screen.getByRole('textbox', { name: 'Notice HTML' });
    await user.clear(notice);
    await user.click(notice);
    await user.paste('<p>Bring a tripod.</p>');
    await user.click(screen.getByRole('button', { name: 'Save' }));
    await waitFor(() =>
      expect(patches(adapter)).toEqual([
        { notice_html: '<p>Bring a tripod.</p>' },
      ]),
    );
    await waitFor(() => expect(notice).toHaveValue('<p>Bring a tripod.</p>'));

    await openTab(user, 'Details');
    expect(description).toHaveValue(`${contest.description} More.`);
    await save(user);
    await waitFor(() =>
      expect(patches(adapter)).toEqual([
        { notice_html: '<p>Bring a tripod.</p>' },
        { description: `${contest.description} More.` },
      ]),
    );
  });

  it('asks before the page is left while a change is unsaved', async () => {
    serveContest(contests.upcoming, {
      'PATCH /contests/4': () => ({
        ...contests.upcoming,
        title: 'Spring photographs!',
      }),
    });
    renderPage();
    const user = userEvent.setup();
    await loaded();
    expect(leaveAsks()).toBe(false);
    await user.type(screen.getByRole('textbox', { name: 'Title' }), '!');
    expect(leaveAsks()).toBe(true);
    // Also from another tab.
    await openTab(user, 'Themes');
    expect(leaveAsks()).toBe(true);
    await openTab(user, 'Details');
    await save(user);
    await screen.findByRole('heading', {
      level: 1,
      name: 'Edit: Spring photographs!',
    });
    expect(leaveAsks()).toBe(false);
  });
});

describe('photograph limits', () => {
  const field = (name: string) => screen.getByRole('textbox', { name });
  const size = () => field('Largest file size (MB)');
  const minLong = () => field('Minimum long edge (px)');
  const maxLong = () => field('Maximum long edge (px)');
  const minShort = () => field('Minimum short edge (px)');

  async function retype(user: UserEvent, input: HTMLElement, text: string) {
    await user.clear(input);
    if (text) await user.type(input, text);
    await user.tab();
  }

  it('shows the stored limits, the size in MB, and empty for unset', async () => {
    serveContest({
      ...contests.upcoming,
      max_file_size: 2_621_440,
      min_long_edge: 2500,
      max_long_edge: null,
      min_short_edge: null,
    });
    renderPage();
    await loaded();
    expect(size()).toHaveValue('2.5');
    expect(minLong()).toHaveValue('2,500');
    expect(maxLong()).toHaveValue('');
    expect(minShort()).toHaveValue('');
    expect(size()).toHaveAccessibleDescription(
      'Leave empty for the most allowed, 10 MB.',
    );
    expect(maxLong()).toHaveAccessibleDescription(
      'Leave empty for the most allowed, 6000 px.',
    );
    expect(minShort()).toHaveAccessibleDescription(
      'Leave empty for no minimum.',
    );
  });

  it('sends the size in bytes, the edges in pixels, and null for a cleared limit', async () => {
    const adapter = serveContest(contests.upcoming, {
      'PATCH /contests/4': (config) => ({
        ...contests.upcoming,
        ...(JSON.parse(String(config.data)) as Partial<Contest>),
      }),
    });
    renderPage();
    const user = userEvent.setup();
    await loaded();
    await retype(user, size(), '2.3');
    await retype(user, minLong(), '');
    await retype(user, maxLong(), '3000');
    await retype(user, minShort(), '1800');
    await save(user);

    await waitFor(() =>
      expect(patches(adapter)).toEqual([
        {
          max_file_size: 2_411_725,
          min_long_edge: null,
          max_long_edge: 3000,
          min_short_edge: 1800,
        },
      ]),
    );
    // The stored bytes read back as the figure entered, and as no change.
    expect(size()).toHaveValue('2.3');
    expect(minLong()).toHaveValue('');
    expect(maxLong()).toHaveValue('3,000');
    expect(minShort()).toHaveValue('1,800');
    await waitFor(() =>
      expect(screen.getByRole('button', { name: 'Save' })).not.toHaveAttribute(
        'inert',
      ),
    );
    await save(user);
    expect(patches(adapter)).toHaveLength(1);
    expect(screen.getByRole('alert')).toHaveTextContent(
      'Nothing has changed, so there is nothing to save.',
    );
  });

  it('keeps a stored size of no whole tenth of a MB unless it is retyped', async () => {
    const adapter = serveContest(
      { ...contests.upcoming, max_file_size: 2_000_000 },
      {
        'PATCH /contests/4': (config) => ({
          ...contests.upcoming,
          max_file_size: 2_000_000,
          ...(JSON.parse(String(config.data)) as Partial<Contest>),
        }),
      },
    );
    renderPage();
    const user = userEvent.setup();
    await loaded();
    expect(size()).toHaveValue('1.9');
    // Visiting the field and typing the figure it shows changes nothing.
    await retype(user, size(), '1.9');
    await retype(user, minShort(), '1000');
    await save(user);
    await waitFor(() =>
      expect(patches(adapter)).toEqual([{ min_short_edge: 1000 }]),
    );

    await retype(user, size(), '2');
    await save(user);
    await waitFor(() =>
      expect(patches(adapter)).toEqual([
        { min_short_edge: 1000 },
        { max_file_size: 2_097_152 },
      ]),
    );
  });

  it('refuses limits beyond the hard limits before it sends them', async () => {
    const adapter = serveContest(contests.upcoming);
    renderPage();
    const user = userEvent.setup();
    await loaded();
    await retype(user, size(), '10.1');
    await retype(user, maxLong(), '6100');
    await save(user);

    expect(size()).toHaveAccessibleDescription(
      expect.stringContaining('The largest file size can be at most 10 MB.'),
    );
    expect(maxLong()).toHaveAccessibleDescription(
      expect.stringContaining('The maximum long edge can be at most 6000 px.'),
    );
    expect(size()).toHaveAttribute('aria-invalid', 'true');
    expect(patches(adapter)).toEqual([]);
  });

  it('accepts the hard limits themselves', async () => {
    const adapter = serveContest(contests.upcoming, {
      'PATCH /contests/4': () => contests.upcoming,
    });
    renderPage();
    const user = userEvent.setup();
    await loaded();
    await retype(user, size(), '10');
    await retype(user, maxLong(), '6000');
    await save(user);
    await waitFor(() =>
      expect(patches(adapter)).toEqual([
        { max_file_size: 10_485_760, max_long_edge: 6000 },
      ]),
    );
  });

  it('refuses a minimum above the longest long edge', async () => {
    const adapter = serveContest(contests.upcoming);
    renderPage();
    const user = userEvent.setup();
    await loaded();
    await retype(user, minLong(), '3000');
    await retype(user, maxLong(), '2800');
    await retype(user, minShort(), '2900');
    await save(user);

    expect(minLong()).toHaveAccessibleDescription(
      expect.stringContaining(
        'The minimum long edge cannot be above the maximum long edge, 2800 px.',
      ),
    );
    expect(minShort()).toHaveAccessibleDescription(
      expect.stringContaining(
        'The minimum short edge cannot be above the maximum long edge, 2800 px.',
      ),
    );
    expect(patches(adapter)).toEqual([]);

    // Unset, the maximum is the hard limit.
    await retype(user, maxLong(), '');
    await retype(user, minLong(), '6100');
    await retype(user, minShort(), '3000');
    await save(user);
    expect(minLong()).toHaveAccessibleDescription(
      expect.stringContaining(
        'The minimum long edge cannot be above the maximum long edge, 6000 px.',
      ),
    );
    expect(minShort()).not.toHaveAttribute('aria-invalid');
    expect(patches(adapter)).toEqual([]);
  });

  it('keeps the limits once the contest has started', async () => {
    serveContest({ ...contests.open, max_file_size: 2_621_440 });
    renderPage();
    await loaded();
    const photos = screen.getByRole('region', { name: 'Photographs' });
    expect(photos).toHaveTextContent(
      'The contest has started, so its photograph limits can no longer change.',
    );
    for (const input of [size(), minLong(), maxLong(), minShort()]) {
      expect(input).toHaveAttribute('readonly');
    }
    expect(size()).toHaveValue('2.5');
  });

  it("shows the server's refusal at the limit's field", async () => {
    serveContest(contests.upcoming, {
      'PATCH /contests/4': (config) => {
        throw httpError(config, 400, {
          min_short_edge: [
            'The minimum short edge cannot be above the maximum long edge, 6,000 px.',
          ],
        });
      },
    });
    renderPage();
    const user = userEvent.setup();
    await loaded();
    await retype(user, minShort(), '1800');
    await save(user);

    await waitFor(() =>
      expect(minShort()).toHaveAccessibleDescription(
        expect.stringContaining(
          'The minimum short edge cannot be above the maximum long edge, 6,000 px.',
        ),
      ),
    );
    expect(minShort()).toHaveAttribute('aria-invalid', 'true');
  });
});
