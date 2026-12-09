import { act, render, screen, waitFor, within } from '@testing-library/react';
import userEvent, { type UserEvent } from '@testing-library/user-event';
import { Provider } from 'react-redux';
import { Link, MemoryRouter, Route, Routes, useLocation } from 'react-router';
import { describe, expect, it } from 'vitest';
import AriaProviders from '../../../app/AriaProviders';
import { createAppStore } from '../../../app/store';
import { formatDateTime } from '../../../shared/utils/formatDate';
import { httpError, serveApi, withStatus } from '../../../test/api';
import { contest } from '../../../test/fixtures';
import NewContest from './NewContest';

function ShownPath() {
  return <p>At {useLocation().pathname}</p>;
}

function renderPage() {
  const store = createAppStore();
  render(
    <Provider store={store}>
      <MemoryRouter initialEntries={['/organizer/contests/new']}>
        <AriaProviders>
          <Link to="/organizer/contests">Your contests</Link>
          <Routes>
            <Route path="/organizer/contests" element={<ShownPath />} />
            <Route path="/organizer/contests/new" element={<NewContest />} />
            <Route
              path="/organizer/contests/:contestId"
              element={<ShownPath />}
            />
          </Routes>
        </AriaProviders>
      </MemoryRouter>
    </Provider>,
  );
  return store;
}

const pad = (value: number) => String(value).padStart(2, '0');

// Types the moment, in the local time zone, into the date-time field with
// the label. English orders the segments day, month, year, hour, minute.
async function typeMoment(
  user: UserEvent,
  label: string,
  moment: Date,
): Promise<void> {
  const group = screen.getByRole('group', { name: label });
  const [day] = within(group).getAllByRole('spinbutton');
  if (!day) throw new Error(`${label} has no segments`);
  await user.click(day);
  await user.keyboard(
    pad(moment.getDate()) +
      pad(moment.getMonth() + 1) +
      String(moment.getFullYear()) +
      pad(moment.getHours()) +
      pad(moment.getMinutes()),
  );
}

const start = new Date(2031, 2, 1, 8, 0);
const end = new Date(2031, 2, 31, 23, 59);
const publish = new Date(2031, 3, 15, 10, 30);

async function fillInDetails(user: UserEvent, title = 'Spring photographs') {
  await user.type(screen.getByRole('textbox', { name: 'Title' }), title);
  await typeMoment(user, 'Entries open', start);
  await typeMoment(user, 'Entries close', end);
  await typeMoment(user, 'Results published', publish);
}

async function fillInTheme(
  user: UserEvent,
  row: HTMLElement,
  title: string,
  photos: string,
) {
  await user.type(within(row).getByRole('textbox', { name: 'Title' }), title);
  await user.type(
    within(row).getByRole('textbox', { name: 'Most photos per entrant' }),
    photos,
  );
}

// React Aria starts a filled date field's description with the moment it
// shows, so the error follows that.
function expectDateError(label: string, message: string): void {
  const group = screen.getByRole('group', { name: label });
  expect(group).toHaveAccessibleDescription(expect.stringContaining(message));
  expect(group.closest('.rl-field')).toHaveClass('rl-field--invalid');
}

const next = (user: UserEvent) =>
  user.click(screen.getByRole('button', { name: 'Next' }));

const back = (user: UserEvent) =>
  user.click(screen.getByRole('button', { name: 'Back' }));

const create = (user: UserEvent) =>
  user.click(screen.getByRole('button', { name: 'Create contest' }));

const stepHeading = () => screen.getByRole('heading', { level: 2 });

const row = (name: string) => screen.getByRole('group', { name });

// On the themes step each theme's row is the only group.
const rowNames = () =>
  screen.getAllByRole('group').map((group) => group.getAttribute('aria-label'));

const posts = (adapter: ReturnType<typeof serveApi>) =>
  adapter.mock.calls
    .filter(([config]) => config.method === 'post')
    .map(([config]): unknown => JSON.parse(String(config.data)));

// Goes through the steps with a contest of one theme, to the review.
async function reachReview(user: UserEvent, title = 'Spring photographs') {
  await fillInDetails(user, title);
  await next(user);
  await fillInTheme(user, row('New theme 1'), 'Nature', '3');
  await next(user);
  await next(user);
  expect(stepHeading()).toHaveTextContent('Review');
}

// Whether the browser would ask before it leaves the page.
function leaveAsks(): boolean {
  const event = new Event('beforeunload', { cancelable: true });
  window.dispatchEvent(event);
  return event.defaultPrevented;
}

// A create that the server answers, with the contest 9, only once the test
// finishes it.
function heldCreate() {
  let finish: (() => void) | undefined;
  const handlers = {
    'POST /contests': () =>
      new Promise((resolve) => {
        finish = () =>
          resolve(withStatus(201, { ...contest, id: 9, title: 'Spring' }));
      }),
  };
  const finishCreate = async () => {
    await waitFor(() => expect(finish).toBeDefined());
    await act(async () => finish?.());
  };
  return { handlers, finishCreate };
}

describe('new contest', () => {
  it('is a page with one heading, its title and its steps', () => {
    serveApi({});
    renderPage();
    const headings = screen.getAllByRole('heading', { level: 1 });
    expect(headings).toHaveLength(1);
    expect(headings[0]).toHaveTextContent('New contest');
    expect(document.title).toBe('New contest · Rola');
    const steps = screen.getByRole('navigation', { name: 'Steps' });
    expect(
      within(steps)
        .getAllByRole('listitem')
        .map((item) => [item.textContent, item.getAttribute('aria-current')]),
    ).toEqual([
      ['1Details', 'step'],
      ['2Themes', null],
      ['3Texts', null],
      ['4Review', null],
    ]);
    expect(within(steps).getByText('Step 1 of 4')).toBeInTheDocument();
    expect(stepHeading()).toHaveTextContent('Details');
    expect(
      screen.getAllByRole('heading', { level: 3 }).map((h) => h.textContent),
    ).toEqual(['Basics', 'Dates', 'Entrant details', 'Photographs']);
    expect(
      screen.queryByRole('button', { name: 'Back' }),
    ).not.toBeInTheDocument();
  });

  it('names the time zone of the dates', () => {
    serveApi({});
    renderPage();
    const zone = Intl.DateTimeFormat().resolvedOptions().timeZone;
    expect(
      screen.getByText(`Times are in your time zone (${zone}).`),
    ).toBeInTheDocument();
  });

  it('names the missing details and stays on the step', async () => {
    const adapter = serveApi({});
    renderPage();
    const user = userEvent.setup();
    await next(user);

    expect(
      screen.getByRole('textbox', { name: 'Title' }),
    ).toHaveAccessibleDescription('Enter a title.');
    for (const label of [
      'Entries open',
      'Entries close',
      'Results published',
    ]) {
      expect(
        screen.getByRole('group', { name: label }),
      ).toHaveAccessibleDescription('Enter a date and a time.');
    }
    expect(screen.getByRole('alert')).toHaveTextContent(
      'Fix the marked fields to go on.',
    );
    expect(stepHeading()).toHaveTextContent('Details');
    expect(posts(adapter)).toEqual([]);
  });

  it("drops a field's error once the field changes", async () => {
    serveApi({});
    renderPage();
    const user = userEvent.setup();
    await next(user);
    const title = screen.getByRole('textbox', { name: 'Title' });
    await user.type(title, 'S');
    expect(title).not.toHaveAccessibleDescription();
    expectDateError('Entries open', 'Enter a date and a time.');
  });

  it('refuses an end in the past', async () => {
    serveApi({});
    renderPage();
    const user = userEvent.setup();
    await user.type(screen.getByRole('textbox', { name: 'Title' }), 'Old');
    await typeMoment(user, 'Entries open', new Date(2020, 0, 1, 8, 0));
    await typeMoment(user, 'Entries close', new Date(2020, 0, 2, 8, 0));
    await typeMoment(user, 'Results published', publish);
    await next(user);
    expectDateError('Entries close', 'Entries must close in the future.');
    expect(stepHeading()).toHaveTextContent('Details');
  });

  it('refuses dates out of order', async () => {
    serveApi({});
    renderPage();
    const user = userEvent.setup();
    await user.type(screen.getByRole('textbox', { name: 'Title' }), 'Mixed');
    await typeMoment(user, 'Entries open', end);
    await typeMoment(user, 'Entries close', start);
    await typeMoment(user, 'Results published', new Date(2031, 2, 1, 7, 0));
    await next(user);
    expectDateError('Entries close', 'Entries must close after they open.');
    expectDateError(
      'Results published',
      'Results cannot be published before entries close.',
    );
    expect(stepHeading()).toHaveTextContent('Details');
  });

  it('requires a detail only once it is asked for', async () => {
    serveApi({});
    renderPage();
    const user = userEvent.setup();
    const asked = screen.getByRole('checkbox', { name: 'Ask for a school' });
    const required = screen.getByRole('checkbox', { name: 'Require a school' });
    expect(required).toBeDisabled();
    await user.click(asked);
    expect(required).toBeEnabled();
    await user.click(required);
    expect(required).toBeChecked();
    // No longer asked for, the detail is no longer required either.
    await user.click(asked);
    expect(required).not.toBeChecked();
    expect(required).toBeDisabled();
  });

  it("goes to the themes and moves focus to the step's heading", async () => {
    serveApi({});
    renderPage();
    const user = userEvent.setup();
    await fillInDetails(user);
    await next(user);

    expect(stepHeading()).toHaveTextContent('Themes');
    expect(stepHeading()).toHaveFocus();
    expect(screen.getByRole('listitem', { current: 'step' })).toHaveTextContent(
      'Themes',
    );
    expect(screen.getByText('Step 2 of 4')).toBeInTheDocument();
    // The themes start with one empty row.
    expect(rowNames()).toEqual(['New theme 1']);
    expect(
      within(row('New theme 1')).getByRole('textbox', { name: 'Title' }),
    ).toHaveValue('');
  });

  it('asks for a title and a number of photos of each theme', async () => {
    serveApi({});
    renderPage();
    const user = userEvent.setup();
    await fillInDetails(user);
    await next(user);
    await user.click(screen.getByRole('button', { name: 'Add theme' }));
    await fillInTheme(user, row('New theme 1'), 'Nature', '3');
    await next(user);

    expect(stepHeading()).toHaveTextContent('Themes');
    const second = row('New theme 2');
    expect(
      within(second).getByRole('textbox', { name: 'Title' }),
    ).toHaveAccessibleDescription('Enter a title.');
    expect(
      within(second).getByRole('textbox', { name: 'Most photos per entrant' }),
    ).toHaveAccessibleDescription('Enter a number of photos.');
    const first = row('Theme Nature');
    expect(
      within(first).getByRole('textbox', { name: 'Title' }),
    ).not.toHaveAccessibleDescription();
    expect(screen.getByRole('alert')).toHaveTextContent(
      'Fix the marked fields to go on.',
    );
  });

  it('asks for at least one theme', async () => {
    serveApi({});
    renderPage();
    const user = userEvent.setup();
    await fillInDetails(user);
    await next(user);
    await user.click(
      screen.getByRole('button', { name: 'Remove New theme 1' }),
    );
    expect(
      screen.queryByRole('group', { name: 'New theme 1' }),
    ).not.toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Add theme' })).toHaveFocus();
    await next(user);

    expect(stepHeading()).toHaveTextContent('Themes');
    expect(screen.getByRole('alert')).toHaveTextContent(
      'Add at least one theme.',
    );
    // Adding one takes the message away and puts focus in its title.
    await user.click(screen.getByRole('button', { name: 'Add theme' }));
    expect(screen.queryByRole('alert')).not.toBeInTheDocument();
    expect(
      within(row('New theme 1')).getByRole('textbox', { name: 'Title' }),
    ).toHaveFocus();
  });

  it('keeps every value when it goes back', async () => {
    serveApi({});
    renderPage();
    const user = userEvent.setup();
    await fillInDetails(user);
    await user.click(
      screen.getByRole('checkbox', { name: 'Ask for a photo club' }),
    );
    await next(user);
    await fillInTheme(user, row('New theme 1'), 'Nature', '3');
    await user.click(
      within(row('Theme Nature')).getByRole('checkbox', { name: 'Series' }),
    );
    await next(user);
    await user.type(
      screen.getByRole('textbox', { name: 'Notice HTML' }),
      '<p>Hello</p>',
    );
    await back(user);
    expect(stepHeading()).toHaveTextContent('Themes');
    expect(stepHeading()).toHaveFocus();
    await back(user);

    expect(stepHeading()).toHaveTextContent('Details');
    expect(screen.getByRole('textbox', { name: 'Title' })).toHaveValue(
      'Spring photographs',
    );
    expect(
      screen.getByRole('checkbox', { name: 'Ask for a photo club' }),
    ).toBeChecked();
    await next(user);
    const nature = row('Theme Nature');
    expect(
      within(nature).getByRole('textbox', { name: 'Most photos per entrant' }),
    ).toHaveValue('3');
    expect(
      within(nature).getByRole('checkbox', { name: 'Series' }),
    ).toBeChecked();
    await next(user);
    expect(screen.getByRole('textbox', { name: 'Notice HTML' })).toHaveValue(
      '<p>Hello</p>',
    );
  });

  it('goes back to an earlier step from the step list', async () => {
    serveApi({});
    renderPage();
    const user = userEvent.setup();
    await reachReview(user);
    const steps = screen.getByRole('navigation', { name: 'Steps' });
    await user.click(within(steps).getByRole('button', { name: 'Themes' }));
    expect(stepHeading()).toHaveTextContent('Themes');
    expect(stepHeading()).toHaveFocus();
    expect(rowNames()).toEqual(['Theme Nature']);
  });

  it('reviews every part of the contest and creates it with one request', async () => {
    const adapter = serveApi({
      'POST /contests': (config) =>
        withStatus(201, {
          ...contest,
          id: 9,
          title: JSON.parse(String(config.data)).title,
        }),
    });
    const store = renderPage();
    const user = userEvent.setup();
    await fillInDetails(user);
    await user.type(
      screen.getByRole('textbox', { name: 'Description' }),
      'Photographs of spring.',
    );
    await user.click(
      screen.getByRole('checkbox', { name: 'Require the date of birth' }),
    );
    await user.click(
      screen.getByRole('checkbox', { name: 'Ask for a photo club' }),
    );
    await user.click(
      screen.getByRole('checkbox', { name: 'Require a photo club' }),
    );
    await user.click(
      screen.getByRole('checkbox', { name: 'Ask for a school' }),
    );
    await next(user);
    await fillInTheme(user, row('New theme 1'), 'Nature', '1');
    await user.click(screen.getByRole('button', { name: 'Add theme' }));
    await fillInTheme(user, row('New theme 2'), 'Portraits', '4');
    await user.click(
      within(row('Theme Portraits')).getByRole('checkbox', { name: 'Series' }),
    );
    await next(user);
    expect(
      screen.getAllByRole('heading', { level: 3 }).map((h) => h.textContent),
    ).toEqual(['Notice', 'Confirmation']);
    await user.type(
      screen.getByRole('textbox', { name: 'Notice HTML' }),
      '<p>Entries <strong>open</strong> soon.</p>',
    );
    await next(user);

    expect(stepHeading()).toHaveTextContent('Review');
    expect(posts(adapter)).toEqual([]);
    const details = screen.getByRole('region', { name: 'Details' });
    const terms = within(details)
      .getAllByRole('term')
      .map((term) => term.textContent);
    const values = within(details)
      .getAllByRole('definition')
      .map((value) => value.textContent);
    expect(terms.map((term, index) => [term, values[index]])).toEqual([
      ['Title', 'Spring photographs'],
      ['Description', 'Photographs of spring.'],
      ['Entries open', formatDateTime(start, 'en')],
      ['Entries close', formatDateTime(end, 'en')],
      ['Results published', formatDateTime(publish, 'en')],
      ['Date of birth', 'Required'],
      ['Photo club', 'Required'],
      ['School', 'Optional'],
    ]);
    const themes = screen.getByRole('region', { name: 'Themes' });
    expect(
      within(themes)
        .getAllByRole('listitem')
        .map((item) => item.textContent),
    ).toEqual(['NatureUp to 1 photo', 'PortraitsUp to 4 photos · Series']);
    // Unset limits: the hard limits for the maxima, none for the minima.
    const photos = screen.getByRole('region', { name: 'Photographs' });
    const limitTerms = within(photos)
      .getAllByRole('term')
      .map((term) => term.textContent);
    const limitValues = within(photos)
      .getAllByRole('definition')
      .map((value) => value.textContent);
    expect(limitTerms.map((term, index) => [term, limitValues[index]])).toEqual(
      [
        ['Largest file size', '10 MB'],
        ['Minimum long edge', 'None'],
        ['Maximum long edge', '6000 px'],
        ['Minimum short edge', 'None'],
      ],
    );
    const texts = screen.getByRole('region', { name: 'Texts' });
    expect(
      within(texts)
        .getAllByRole('term')
        .map((term) => term.textContent),
    ).toEqual(['Notice', 'Confirmation']);
    const [notice, confirmation] = within(texts).getAllByRole('definition');
    // The notice as the pages show it.
    expect(notice?.querySelector('strong')).toHaveTextContent('open');
    expect(confirmation).toHaveTextContent('None');

    await create(user);
    expect(
      await screen.findByText('At /organizer/contests/9'),
    ).toBeInTheDocument();
    expect(posts(adapter)).toEqual([
      {
        title: 'Spring photographs',
        description: 'Photographs of spring.',
        start_date: start.toISOString(),
        end_date: end.toISOString(),
        publish_date: publish.toISOString(),
        date_of_birth_required: true,
        club_visible: true,
        club_required: true,
        school_visible: true,
        school_required: false,
        max_file_size: null,
        min_long_edge: null,
        max_long_edge: null,
        min_short_edge: null,
        themes: [
          { title: 'Nature', max_photos: 1, is_series: false },
          { title: 'Portraits', max_photos: 4, is_series: true },
        ],
        notice_html: '<p>Entries <strong>open</strong> soon.</p>',
      },
    ]);
    expect(store.getState().notifications).toMatchObject({
      severity: 'success',
      message: 'Spring photographs was created.',
    });
  });

  it('goes from the review to the step that edits a part', async () => {
    serveApi({});
    renderPage();
    const user = userEvent.setup();
    await reachReview(user);
    expect(
      within(screen.getByRole('region', { name: 'Texts' })).getAllByText(
        'None',
      ),
    ).toHaveLength(2);

    await user.click(screen.getByRole('button', { name: 'Edit the texts' }));
    expect(stepHeading()).toHaveTextContent('Texts');
    expect(stepHeading()).toHaveFocus();
    await next(user);
    await user.click(screen.getByRole('button', { name: 'Edit the themes' }));
    expect(stepHeading()).toHaveTextContent('Themes');
    await next(user);
    await next(user);
    await user.click(screen.getByRole('button', { name: 'Edit the details' }));
    expect(stepHeading()).toHaveTextContent('Details');
    expect(screen.getByRole('textbox', { name: 'Title' })).toHaveValue(
      'Spring photographs',
    );
    await next(user);
    await next(user);
    await next(user);
    await user.click(
      screen.getByRole('button', { name: 'Edit the photograph limits' }),
    );
    expect(stepHeading()).toHaveTextContent('Details');
    expect(stepHeading()).toHaveFocus();
  });

  it('reviews the photograph limits entered', async () => {
    serveApi({});
    renderPage();
    const user = userEvent.setup();
    await user.type(
      screen.getByRole('textbox', { name: 'Largest file size (MB)' }),
      '2.5',
    );
    await user.type(
      screen.getByRole('textbox', { name: 'Minimum long edge (px)' }),
      '2000',
    );
    await user.type(
      screen.getByRole('textbox', { name: 'Maximum long edge (px)' }),
      '3000',
    );
    await user.type(
      screen.getByRole('textbox', { name: 'Minimum short edge (px)' }),
      '1500',
    );
    await reachReview(user);

    const photos = screen.getByRole('region', { name: 'Photographs' });
    expect(
      within(photos)
        .getAllByRole('definition')
        .map((value) => value.textContent),
    ).toEqual(['2.5 MB', '2000 px', '3000 px', '1500 px']);
  });

  it('sends a start that has passed, so that entries open at once', async () => {
    const opened = new Date(2020, 0, 1, 0, 0);
    const adapter = serveApi({
      'POST /contests': () => withStatus(201, { ...contest, id: 9 }),
    });
    renderPage();
    const user = userEvent.setup();
    await user.type(screen.getByRole('textbox', { name: 'Title' }), 'Today');
    await typeMoment(user, 'Entries open', opened);
    await typeMoment(user, 'Entries close', end);
    await typeMoment(user, 'Results published', publish);
    await next(user);
    await fillInTheme(user, row('New theme 1'), 'Nature', '3');
    await next(user);
    await next(user);
    await create(user);
    expect(
      await screen.findByText('At /organizer/contests/9'),
    ).toBeInTheDocument();
    expect(posts(adapter)).toMatchObject([
      { start_date: opened.toISOString() },
    ]);
  });

  it('sends the photograph limits entered, the size in bytes', async () => {
    const adapter = serveApi({
      'POST /contests': () => withStatus(201, { ...contest, id: 9 }),
    });
    renderPage();
    const user = userEvent.setup();
    await user.type(
      screen.getByRole('textbox', { name: 'Largest file size (MB)' }),
      '2.5',
    );
    await user.type(
      screen.getByRole('textbox', { name: 'Minimum short edge (px)' }),
      '1800',
    );
    await reachReview(user);
    await create(user);
    expect(
      await screen.findByText('At /organizer/contests/9'),
    ).toBeInTheDocument();
    expect(posts(adapter)).toMatchObject([
      {
        max_file_size: 2_621_440,
        min_long_edge: null,
        max_long_edge: null,
        min_short_edge: 1800,
      },
    ]);
  });

  it('refuses photograph limits beyond the hard limits on the details step', async () => {
    serveApi({});
    renderPage();
    const user = userEvent.setup();
    await fillInDetails(user);
    const maxLong = screen.getByRole('textbox', {
      name: 'Maximum long edge (px)',
    });
    await user.type(maxLong, '6100');
    await next(user);

    expect(maxLong).toHaveAccessibleDescription(
      expect.stringContaining('The maximum long edge can be at most 6000 px.'),
    );
    expect(stepHeading()).toHaveTextContent('Details');
  });

  it("shows the server's refusals on the first step that has one", async () => {
    serveApi({
      'POST /contests': (config) => {
        throw httpError(config, 400, {
          title: ['Ensure this field has no more than 100 characters.'],
          club_required: ['A required club must also be visible.'],
          themes: {
            1: {
              max_photos: ['Ensure this value is less than or equal to 100.'],
            },
          },
          notice_html: ['Ensure this field has no more than 50000 characters.'],
        });
      },
    });
    renderPage();
    const user = userEvent.setup();
    await fillInDetails(user);
    await next(user);
    await fillInTheme(user, row('New theme 1'), 'Nature', '3');
    await user.click(screen.getByRole('button', { name: 'Add theme' }));
    await fillInTheme(user, row('New theme 2'), 'Portraits', '4');
    await next(user);
    await next(user);
    await create(user);

    await waitFor(() => expect(stepHeading()).toHaveTextContent('Details'));
    expect(stepHeading()).toHaveFocus();
    expect(
      screen.getByRole('textbox', { name: 'Title' }),
    ).toHaveAccessibleDescription(
      'Ensure this field has no more than 100 characters.',
    );
    const entrants = screen.getByRole('region', { name: 'Entrant details' });
    expect(within(entrants).getByRole('alert')).toHaveTextContent(
      'A required club must also be visible.',
    );
    expect(
      screen
        .getAllByRole('alert')
        .map((alert) => alert.textContent)
        .at(-1),
    ).toBe('Fix the marked fields to go on.');

    await user.type(
      screen.getByRole('textbox', { name: 'Title' }),
      '{Backspace}',
    );
    await next(user);
    // The second theme sent is the one that the server refused.
    expect(
      within(row('Theme Portraits')).getByRole('textbox', {
        name: 'Most photos per entrant',
      }),
    ).toHaveAccessibleDescription(
      'Ensure this value is less than or equal to 100.',
    );
    expect(
      within(row('Theme Nature')).getByRole('textbox', {
        name: 'Most photos per entrant',
      }),
    ).not.toHaveAccessibleDescription();
    expect(screen.getByRole('alert')).toHaveTextContent(
      'Fix the marked fields to go on.',
    );
    await user.type(
      within(row('Theme Portraits')).getByRole('textbox', {
        name: 'Most photos per entrant',
      }),
      '{Backspace}5',
    );
    await next(user);
    expect(stepHeading()).toHaveTextContent('Texts');
    expect(
      screen.getByRole('textbox', { name: 'Notice HTML' }),
    ).toHaveAccessibleDescription(
      'Ensure this field has no more than 50000 characters.',
    );
  });

  it("shows the server's refusal of the list of themes on the themes", async () => {
    serveApi({
      'POST /contests': (config) => {
        throw httpError(config, 400, {
          themes: ['A contest needs at least one theme.'],
        });
      },
    });
    renderPage();
    const user = userEvent.setup();
    await reachReview(user);
    await create(user);

    await waitFor(() => expect(stepHeading()).toHaveTextContent('Themes'));
    expect(screen.getByRole('alert')).toHaveTextContent(
      'A contest needs at least one theme.',
    );
  });

  it('shows a refusal of no field above Create contest', async () => {
    serveApi({
      'POST /contests': (config) => {
        throw httpError(config, 400, {
          header_image: ['Upload a valid image.'],
        });
      },
    });
    renderPage();
    const user = userEvent.setup();
    await reachReview(user);
    await create(user);

    expect(await screen.findByRole('alert')).toHaveTextContent(
      'Upload a valid image.',
    );
    expect(stepHeading()).toHaveTextContent('Review');
  });

  it('shows why another failure stopped the create', async () => {
    serveApi({
      'POST /contests': (config) => {
        throw httpError(config, 403, { detail: 'Forbidden' });
      },
    });
    renderPage();
    const user = userEvent.setup();
    await reachReview(user);
    await create(user);
    expect(await screen.findByRole('alert')).toHaveTextContent(
      'You do not have permission to perform this action.',
    );
    expect(stepHeading()).toHaveTextContent('Review');
    await waitFor(() =>
      expect(
        screen.getByRole('button', { name: 'Create contest' }),
      ).not.toHaveAttribute('aria-disabled'),
    );
  });

  it('sends the contest once while it is being created', async () => {
    const { handlers, finishCreate } = heldCreate();
    const adapter = serveApi(handlers);
    renderPage();
    const user = userEvent.setup();
    await reachReview(user, 'Spring');
    await create(user);

    const button = screen.getByRole('button', { name: 'Create contest' });
    await waitFor(() =>
      expect(button).toHaveAttribute('aria-disabled', 'true'),
    );
    expect(screen.getByRole('button', { name: 'Back' })).toHaveAttribute(
      'aria-disabled',
      'true',
    );
    await user.click(button);
    expect(posts(adapter)).toHaveLength(1);

    await finishCreate();
    expect(
      await screen.findByText('At /organizer/contests/9'),
    ).toBeInTheDocument();
    expect(posts(adapter)).toHaveLength(1);
  });

  it('leaves an organizer who went elsewhere there once the contest is created', async () => {
    const { handlers, finishCreate } = heldCreate();
    serveApi(handlers);
    const store = renderPage();
    const user = userEvent.setup();
    await reachReview(user, 'Spring');
    await create(user);
    await user.click(screen.getByRole('link', { name: 'Your contests' }));
    expect(screen.getByText('At /organizer/contests')).toBeInTheDocument();

    await finishCreate();
    await waitFor(() =>
      expect(store.getState().notifications).toMatchObject({
        severity: 'success',
        message: 'Spring was created.',
      }),
    );
    expect(screen.getByText('At /organizer/contests')).toBeInTheDocument();
  });

  it('asks before the page is left once anything is entered', async () => {
    serveApi({});
    renderPage();
    const user = userEvent.setup();
    expect(leaveAsks()).toBe(false);
    const title = screen.getByRole('textbox', { name: 'Title' });
    await user.type(title, 'S');
    expect(leaveAsks()).toBe(true);
    await user.clear(title);
    expect(leaveAsks()).toBe(false);
    await fillInDetails(user);
    await next(user);
    await user.type(
      within(row('New theme 1')).getByRole('textbox', { name: 'Title' }),
      'N',
    );
    expect(leaveAsks()).toBe(true);
  });
});
