import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent, { type UserEvent } from '@testing-library/user-event';
import { Provider } from 'react-redux';
import { MemoryRouter, Route, Routes } from 'react-router';
import { describe, expect, it } from 'vitest';
import AriaProviders from '../../../app/AriaProviders';
import { createAppStore } from '../../../app/store';
import type { Contest } from '../../../shared/api/types';
import { httpError, serveApi } from '../../../test/api';
import { contest } from '../../../test/fixtures';
import ManageContest from './ManageContest';

function renderPage(path = '/organizer/contests/4/edit/texts') {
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

const notice = '<p>Read the rules first.</p>';
const confirmation = '<p>Thank you for entering.</p>';

// The contest 4 in each stage, by its dates around now.
const contests = {
  upcoming: managed(10, 40, 50),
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
    notice_html: notice,
    confirmation_html: confirmation,
  };
}

// Answers the page's load of the contest with the given one.
function serveContest(
  shown: Contest,
  handlers: Parameters<typeof serveApi>[0] = {},
) {
  return serveApi({ 'GET /contests/4': () => shown, ...handlers });
}

const patches = (adapter: ReturnType<typeof serveApi>) =>
  adapter.mock.calls
    .filter(([config]) => config.method === 'patch')
    .map(([config]): unknown => JSON.parse(String(config.data)));

const loaded = () => screen.findByRole('heading', { level: 2, name: 'Notice' });

const field = (name: string) => screen.getByRole('textbox', { name });

const preview = (name: string) => screen.getByRole('region', { name });

// Replaces the field's text with the HTML, as pasting it would.
async function replaceText(user: UserEvent, name: string, html: string) {
  await user.clear(field(name));
  await user.click(field(name));
  await user.paste(html);
}

const save = (user: UserEvent) =>
  user.click(screen.getByRole('button', { name: 'Save' }));

// Whether the browser would ask before it leaves the page.
function leaveAsks(): boolean {
  const event = new Event('beforeunload', { cancelable: true });
  window.dispatchEvent(event);
  return event.defaultPrevented;
}

const cleanedNote =
  'The server cleaned the HTML as it saved it, so the field now shows the HTML as it was saved.';

describe('manage contest texts', () => {
  it('shows each text as HTML beside its preview', async () => {
    const adapter = serveContest(contests.upcoming);
    renderPage();
    await loaded();

    expect(screen.getAllByRole('heading', { level: 1 })).toHaveLength(1);
    const tabs = screen.getByRole('navigation', { name: 'Contest settings' });
    expect(within(tabs).getByRole('link', { name: 'Texts' })).toHaveAttribute(
      'aria-current',
      'page',
    );
    expect(
      screen.getAllByRole('heading', { level: 2 }).map((h) => h.textContent),
    ).toEqual(['Notice', 'Confirmation']);
    expect(field('Notice HTML')).toHaveValue(notice);
    expect(field('Confirmation HTML')).toHaveValue(confirmation);
    expect(
      within(preview('Preview of the notice')).getByText(
        'Read the rules first.',
        { selector: 'p' },
      ),
    ).toBeInTheDocument();
    expect(
      within(preview('Preview of the confirmation')).getByText(
        'Thank you for entering.',
        { selector: 'p' },
      ),
    ).toBeInTheDocument();
    expect(
      adapter.mock.calls.map(([config]) => [config.method, config.url]),
    ).toEqual([['get', '/contests/4']]);
  });

  it('says what an empty text leaves the pages showing', async () => {
    serveContest({
      ...contests.upcoming,
      notice_html: '',
      confirmation_html: '  ',
    });
    renderPage();
    await loaded();
    expect(preview('Preview of the notice')).toHaveTextContent(
      "There is no notice, so the contest's page shows none.",
    );
    expect(preview('Preview of the confirmation')).toHaveTextContent(
      'There is no confirmation, so entrants see “Your photographs have been submitted.”',
    );
  });

  it('previews the HTML as it is typed, without script or classes', async () => {
    const adapter = serveContest(contests.upcoming);
    renderPage();
    const user = userEvent.setup();
    await loaded();
    await replaceText(
      user,
      'Notice HTML',
      '<p class="h1 rl-overlay">Bring <strong>a tripod</strong>.</p>' +
        '<script>window.stolen = true;</script>' +
        '<img src="x" onerror="window.stolen = true">',
    );

    const shown = preview('Preview of the notice');
    const paragraph = within(shown).getByText(/^Bring/, { selector: 'p' });
    expect(paragraph).toHaveTextContent('Bring a tripod.');
    expect(paragraph).not.toHaveAttribute('class');
    expect(within(paragraph).getByText('a tripod').tagName).toBe('STRONG');
    expect(shown.querySelector('script')).toBeNull();
    expect(shown).not.toHaveTextContent('stolen');
    expect(shown.querySelector('img')).not.toHaveAttribute('onerror');
    // The other text's preview is its own.
    expect(preview('Preview of the confirmation')).toHaveTextContent(
      'Thank you for entering.',
    );
    expect(patches(adapter)).toEqual([]);
  });

  it('sends only the changed text and shows what the server stored', async () => {
    const sent = '<p class="lead">Bring a tripod.</p><script>x()</script>';
    const cleaned = '<p>Bring a tripod.</p>';
    const adapter = serveContest(contests.published, {
      'PATCH /contests/4': () => ({
        ...contests.published,
        notice_html: cleaned,
        modified: '2026-06-01T00:00:00Z',
      }),
    });
    const store = renderPage();
    const user = userEvent.setup();
    await loaded();
    await replaceText(user, 'Notice HTML', sent);
    await save(user);

    // The texts change in every stage, the published one too.
    await waitFor(() => expect(field('Notice HTML')).toHaveValue(cleaned));
    expect(patches(adapter)).toEqual([{ notice_html: sent }]);
    const section = screen.getByRole('region', { name: 'Notice' });
    expect(within(section).getByRole('alert')).toHaveTextContent(cleanedNote);
    expect(field('Confirmation HTML')).toHaveValue(confirmation);
    expect(store.getState().notifications).toMatchObject({
      severity: 'success',
      message: 'Changes to Spring photographs were saved.',
    });

    // The stored text is now the one the form compares with.
    await save(user);
    expect(patches(adapter)).toHaveLength(1);
    expect(screen.getByRole('alert')).toHaveTextContent(
      'Nothing has changed, so there is nothing to save.',
    );

    // The note is about the stored text, which the field no longer holds.
    await user.type(field('Notice HTML'), ' ');
    expect(screen.queryByText(cleanedNote)).not.toBeInTheDocument();
  });

  it('says nothing of cleaning when the server stored the text as sent', async () => {
    const sent = '<p>Thanks, see you at the exhibition.</p>';
    const adapter = serveContest(contests.upcoming, {
      'PATCH /contests/4': () => ({
        ...contests.upcoming,
        confirmation_html: sent,
      }),
    });
    renderPage();
    const user = userEvent.setup();
    await loaded();
    await replaceText(user, 'Confirmation HTML', sent);
    await save(user);

    await waitFor(() => expect(patches(adapter)).toHaveLength(1));
    expect(patches(adapter)).toEqual([{ confirmation_html: sent }]);
    expect(field('Confirmation HTML')).toHaveValue(sent);
    expect(screen.queryByText(cleanedNote)).not.toBeInTheDocument();
  });

  it('says nothing of cleaning when the server only trimmed the text', async () => {
    const stored = '<p>Thanks, see you at the exhibition.</p>';
    const adapter = serveContest(contests.upcoming, {
      'PATCH /contests/4': () => ({
        ...contests.upcoming,
        confirmation_html: stored,
      }),
    });
    renderPage();
    const user = userEvent.setup();
    await loaded();
    await replaceText(user, 'Confirmation HTML', `\n${stored}\n `);
    await save(user);

    await waitFor(() => expect(field('Confirmation HTML')).toHaveValue(stored));
    expect(patches(adapter)).toEqual([{ confirmation_html: `\n${stored}\n ` }]);
    expect(screen.queryByText(cleanedNote)).not.toBeInTheDocument();
  });

  it('keeps what is typed while a save is under way', async () => {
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
    await replaceText(user, 'Notice HTML', '<p class="x">First</p>');
    await save(user);
    await waitFor(() => expect(patches(adapter)).toHaveLength(1));
    expect(screen.getByRole('button', { name: 'Save' })).toHaveAttribute(
      'aria-disabled',
      'true',
    );
    await user.type(field('Notice HTML'), ' later');

    answer({ ...contests.upcoming, notice_html: '<p>First</p>' });
    await waitFor(() =>
      expect(screen.getByRole('button', { name: 'Save' })).not.toHaveAttribute(
        'aria-disabled',
      ),
    );
    expect(field('Notice HTML')).toHaveValue('<p class="x">First</p> later');
    expect(screen.queryByText(cleanedNote)).not.toBeInTheDocument();

    // The later text differs from the stored one, so it is sent next.
    await save(user);
    await waitFor(() => expect(patches(adapter)).toHaveLength(2));
    expect(patches(adapter)[1]).toEqual({
      notice_html: '<p class="x">First</p> later',
    });
  });

  it("shows the server's refusal at the text it names", async () => {
    serveContest(contests.upcoming, {
      'PATCH /contests/4': (config) => {
        throw httpError(config, 400, {
          notice_html: ['Ensure this field has no more than 50000 characters.'],
          publish_date: ['The publish date is not valid.'],
        });
      },
    });
    renderPage();
    const user = userEvent.setup();
    await loaded();
    await user.type(field('Notice HTML'), '<p>More</p>');
    await save(user);

    await waitFor(() =>
      expect(field('Notice HTML')).toHaveAttribute('aria-invalid', 'true'),
    );
    expect(field('Notice HTML')).toHaveAccessibleDescription(
      'Ensure this field has no more than 50000 characters.',
    );
    const alerts = screen
      .getAllByRole('alert')
      .map((alert) => alert.textContent);
    expect(alerts).toContain('Fix the marked fields, then save again.');
    // A key that the form has no field for is shown above the Save button.
    expect(alerts).toContain('The publish date is not valid.');
    // The field keeps what was typed.
    expect(field('Notice HTML')).toHaveValue(`${notice}<p>More</p>`);

    await user.type(field('Notice HTML'), ' ');
    expect(field('Notice HTML')).not.toHaveAttribute('aria-invalid');
    expect(
      screen.queryByText('Fix the marked fields, then save again.'),
    ).not.toBeInTheDocument();
  });

  it('does not mark a text changed while its refused save was under way', async () => {
    let refuse: () => void = () => {
      throw new Error('The save was not sent');
    };
    const adapter = serveContest(contests.upcoming, {
      'PATCH /contests/4': (config) =>
        new Promise<Contest>((_resolve, reject) => {
          refuse = () => {
            reject(
              httpError(config, 400, {
                notice_html: ['The HTML is too long.'],
                confirmation_html: ['The HTML is too long.'],
              }),
            );
          };
        }),
    });
    renderPage();
    const user = userEvent.setup();
    await loaded();
    await user.type(field('Notice HTML'), '<p>More</p>');
    await user.type(field('Confirmation HTML'), '<p>More</p>');
    await save(user);
    await waitFor(() => expect(patches(adapter)).toHaveLength(1));
    await user.type(field('Notice HTML'), ' later');

    refuse();
    // The confirmation still holds the refused text.
    await waitFor(() =>
      expect(field('Confirmation HTML')).toHaveAttribute(
        'aria-invalid',
        'true',
      ),
    );
    expect(field('Notice HTML')).not.toHaveAttribute('aria-invalid');
    expect(field('Notice HTML')).toHaveValue(`${notice}<p>More</p> later`);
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
    await user.type(field('Confirmation HTML'), '<p>More</p>');
    await save(user);

    expect(await screen.findByRole('alert')).toHaveTextContent(
      'Request failed. Please try again.',
    );
    expect(field('Confirmation HTML')).toHaveValue(
      `${confirmation}<p>More</p>`,
    );
    expect(field('Confirmation HTML')).not.toHaveAttribute('aria-invalid');
  });

  it('keeps an unsaved text across tabs', async () => {
    serveContest(contests.upcoming);
    renderPage();
    const user = userEvent.setup();
    await loaded();
    await replaceText(user, 'Notice HTML', '<p>Bring a tripod.</p>');

    await user.click(screen.getByRole('link', { name: 'Details' }));
    expect(
      screen.queryByRole('textbox', { name: 'Notice HTML' }),
    ).not.toBeInTheDocument();
    await user.click(screen.getByRole('link', { name: 'Texts' }));
    expect(field('Notice HTML')).toHaveValue('<p>Bring a tripod.</p>');
    expect(preview('Preview of the notice')).toHaveTextContent(
      'Bring a tripod.',
    );
  });

  it('asks before the page is left while a text is unsaved', async () => {
    serveContest(contests.upcoming, {
      'PATCH /contests/4': () => ({
        ...contests.upcoming,
        notice_html: '<p>Bring a tripod.</p>',
      }),
    });
    renderPage();
    const user = userEvent.setup();
    await loaded();
    expect(leaveAsks()).toBe(false);
    await replaceText(user, 'Notice HTML', '<p>Bring a tripod.</p>');
    expect(leaveAsks()).toBe(true);
    await save(user);
    await waitFor(() => expect(leaveAsks()).toBe(false));
  });
});
