import { act, render, screen, waitFor, within } from '@testing-library/react';
import userEvent, { type UserEvent } from '@testing-library/user-event';
import { Provider } from 'react-redux';
import { Link, MemoryRouter, Route, Routes, useLocation } from 'react-router';
import { describe, expect, it } from 'vitest';
import AriaProviders from '../../../app/AriaProviders';
import { createAppStore } from '../../../app/store';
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
              path="/organizer/contests/:contestId/themes"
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

async function fillIn(user: UserEvent, title = 'Spring photographs') {
  await user.type(screen.getByRole('textbox', { name: 'Title' }), title);
  await typeMoment(user, 'Entries open', start);
  await typeMoment(user, 'Entries close', end);
  await typeMoment(user, 'Results published', publish);
}

// React Aria starts a filled date field's description with the moment it
// shows, so the error follows that.
function expectDateError(label: string, message: string): void {
  const group = screen.getByRole('group', { name: label });
  expect(group).toHaveAccessibleDescription(expect.stringContaining(message));
  expect(group.closest('.rl-field')).toHaveClass('rl-field--invalid');
}

const save = (user: UserEvent) =>
  user.click(screen.getByRole('button', { name: 'Save' }));

const posts = (adapter: ReturnType<typeof serveApi>) =>
  adapter.mock.calls
    .filter(([config]) => config.method === 'post')
    .map(([config]): unknown => JSON.parse(String(config.data)));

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
  it('is a page with one heading and its title', () => {
    serveApi({});
    renderPage();
    const headings = screen.getAllByRole('heading', { level: 1 });
    expect(headings).toHaveLength(1);
    expect(headings[0]).toHaveTextContent('New contest');
    expect(document.title).toBe('New contest · Rola');
    expect(
      screen.getAllByRole('heading', { level: 2 }).map((h) => h.textContent),
    ).toEqual(['Basics', 'Dates', 'Entrant details']);
  });

  it('names the time zone of the dates', () => {
    serveApi({});
    renderPage();
    const zone = Intl.DateTimeFormat().resolvedOptions().timeZone;
    expect(
      screen.getByText(`Times are in your time zone (${zone}).`),
    ).toBeInTheDocument();
  });

  it('creates the contest with its moments as instants, then opens its themes', async () => {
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
    await fillIn(user);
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
    await save(user);

    expect(
      await screen.findByText('At /organizer/contests/9/themes'),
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
      },
    ]);
    expect(store.getState().notifications).toMatchObject({
      severity: 'success',
      message: 'Spring photographs was created. Add its themes next.',
    });
  });

  it('names the missing values without sending anything', async () => {
    const adapter = serveApi({});
    renderPage();
    const user = userEvent.setup();
    await save(user);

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
      'Fix the marked fields, then save again.',
    );
    expect(posts(adapter)).toEqual([]);
  });

  it("drops a field's error once the field changes", async () => {
    serveApi({});
    renderPage();
    const user = userEvent.setup();
    await save(user);
    const title = screen.getByRole('textbox', { name: 'Title' });
    await user.type(title, 'S');
    expect(title).not.toHaveAccessibleDescription();
    expectDateError('Entries open', 'Enter a date and a time.');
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
    await save(user);
    expect(
      await screen.findByText('At /organizer/contests/9/themes'),
    ).toBeInTheDocument();
    expect(posts(adapter)).toMatchObject([
      { start_date: opened.toISOString() },
    ]);
  });

  it('refuses an end in the past', async () => {
    const adapter = serveApi({});
    renderPage();
    const user = userEvent.setup();
    await user.type(screen.getByRole('textbox', { name: 'Title' }), 'Old');
    await typeMoment(user, 'Entries open', new Date(2020, 0, 1, 8, 0));
    await typeMoment(user, 'Entries close', new Date(2020, 0, 2, 8, 0));
    await typeMoment(user, 'Results published', publish);
    await save(user);
    expectDateError('Entries close', 'Entries must close in the future.');
    expect(posts(adapter)).toEqual([]);
  });

  it('refuses dates out of order', async () => {
    const adapter = serveApi({});
    renderPage();
    const user = userEvent.setup();
    await user.type(screen.getByRole('textbox', { name: 'Title' }), 'Mixed');
    await typeMoment(user, 'Entries open', end);
    await typeMoment(user, 'Entries close', start);
    await typeMoment(user, 'Results published', new Date(2031, 2, 1, 7, 0));
    await save(user);
    expectDateError('Entries close', 'Entries must close after they open.');
    expectDateError(
      'Results published',
      'Results cannot be published before entries close.',
    );
    expect(posts(adapter)).toEqual([]);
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

  it("shows the server's refusals at their fields", async () => {
    serveApi({
      'POST /contests': (config) => {
        throw httpError(config, 400, {
          title: ['Ensure this field has no more than 100 characters.'],
          end_date: ['The end date must be after the start date.'],
          club_required: ['A required club must also be visible.'],
          header_image: ['Upload a valid image.'],
        });
      },
    });
    renderPage();
    const user = userEvent.setup();
    await fillIn(user);
    await save(user);

    expect(
      await screen.findByText(
        'Ensure this field has no more than 100 characters.',
      ),
    ).toBeInTheDocument();
    expect(
      screen.getByRole('textbox', { name: 'Title' }),
    ).toHaveAccessibleDescription(
      'Ensure this field has no more than 100 characters.',
    );
    expectDateError(
      'Entries close',
      'The end date must be after the start date.',
    );
    const entrants = screen.getByRole('region', { name: 'Entrant details' });
    expect(within(entrants).getByRole('alert')).toHaveTextContent(
      'A required club must also be visible.',
    );
    // A message for no field of the form is shown above the Save button.
    expect(
      screen
        .getAllByRole('alert')
        .map((alert) => alert.textContent)
        .filter((text) => text === 'Upload a valid image.'),
    ).toHaveLength(1);
    expect(screen.getByRole('button', { name: 'Save' })).not.toHaveAttribute(
      'aria-disabled',
    );
  });

  it('names a field that only the server refuses above the Save button', async () => {
    serveApi({
      'POST /contests': (config) => {
        throw httpError(config, 400, {
          title: ['Ensure this field has no more than 100 characters.'],
        });
      },
    });
    renderPage();
    const user = userEvent.setup();
    await fillIn(user);
    await save(user);

    expect(await screen.findByRole('alert')).toHaveTextContent(
      'Fix the marked fields, then save again.',
    );
    expect(
      screen.getByRole('textbox', { name: 'Title' }),
    ).toHaveAccessibleDescription(
      'Ensure this field has no more than 100 characters.',
    );
  });

  it('sends the contest once while it is being saved', async () => {
    const { handlers, finishCreate } = heldCreate();
    const adapter = serveApi(handlers);
    renderPage();
    const user = userEvent.setup();
    await fillIn(user, 'Spring');
    await save(user);

    const button = screen.getByRole('button', { name: 'Save' });
    await waitFor(() =>
      expect(button).toHaveAttribute('aria-disabled', 'true'),
    );
    await user.click(button);
    await user.type(screen.getByRole('textbox', { name: 'Title' }), '{Enter}');
    expect(posts(adapter)).toHaveLength(1);

    await finishCreate();
    expect(
      await screen.findByText('At /organizer/contests/9/themes'),
    ).toBeInTheDocument();
    expect(posts(adapter)).toHaveLength(1);
  });

  it('leaves an organizer who went elsewhere there once the contest is created', async () => {
    const { handlers, finishCreate } = heldCreate();
    serveApi(handlers);
    const store = renderPage();
    const user = userEvent.setup();
    await fillIn(user, 'Spring');
    await save(user);
    await user.click(screen.getByRole('link', { name: 'Your contests' }));
    expect(screen.getByText('At /organizer/contests')).toBeInTheDocument();

    await finishCreate();
    await waitFor(() =>
      expect(store.getState().notifications).toMatchObject({
        severity: 'success',
        message: 'Spring was created. Add its themes next.',
      }),
    );
    expect(screen.getByText('At /organizer/contests')).toBeInTheDocument();
  });

  it('shows why another failure stopped the save', async () => {
    serveApi({
      'POST /contests': (config) => {
        throw httpError(config, 403, { detail: 'Forbidden' });
      },
    });
    renderPage();
    const user = userEvent.setup();
    await fillIn(user);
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
});
