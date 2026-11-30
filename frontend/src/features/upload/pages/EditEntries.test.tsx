import { act, screen, waitFor, within } from '@testing-library/react';
import userEvent, { type UserEvent } from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import '../../../app/i18n/config';
import store from '../../../app/store';
import type { Contest, Image, SubmissionSet } from '../../../shared/api/types';
import {
  httpError,
  page,
  serveApi,
  signIn,
  withStatus,
} from '../../../test/api';
import { open, travel } from '../../../test/app';
import {
  author,
  contest,
  contestWithTheme,
  submission,
  submissionSet,
} from '../../../test/fixtures';
import { deleteMessage } from '../../notifications';
import { uploadReset } from '../state/actions';

// jsdom does not decode images; validation only needs their dimensions.
class DecodedImage {
  width = 3000;
  height = 2000;
  onload: (() => void) | null = null;
  onerror: (() => void) | null = null;
  #src = '';

  get src(): string {
    return this.#src;
  }

  set src(value: string) {
    this.#src = value;
    queueMicrotask(() => this.onload?.());
  }
}

function photograph(name: string): File {
  return new File(['jpeg'], name, { type: 'image/jpeg' });
}

function stored(id: number): Image {
  return {
    id,
    created: '2026-01-01T00:00:00Z',
    modified: '2026-01-01T00:00:00Z',
    file: `https://media.example/${id}.jpg`,
    thumbnail: `https://media.example/${id}-thumbnail.jpg`,
  };
}

// Nature takes three photographs, one per submission.
const threePhotos: Contest = contestWithTheme({ max_photos: 3 });

const entry: SubmissionSet = {
  ...submissionSet,
  submissions: [
    { ...submission(11, 'Forest'), files: [stored(31)] },
    { ...submission(12, 'River'), files: [stored(32)] },
  ],
};

function editApi(overrides: Parameters<typeof serveApi>[0] = {}) {
  let photographId = 40;
  return serveApi({
    'GET /contests/1': () => threePhotos,
    'GET /submission-sets': () => page([entry]),
    'POST /files': () => {
      photographId += 1;
      return withStatus(201, { ...stored(photographId), thumbnail: null });
    },
    'PUT /submission-sets/5': () => entry,
    'GET /contests': () => page([threePhotos]),
    'GET /submissions': () => page(entry.submissions),
    ...overrides,
  });
}

const editPath = `/contest/1/entries/${author.id}/edit`;

function slotInputs(): HTMLElement[] {
  return screen.getAllByLabelText('Select photograph');
}

function input(index: number): HTMLElement {
  const found = slotInputs()[index];
  if (!found) {
    throw new Error(`The form has no photograph slot ${index + 1}`);
  }
  return found;
}

async function removePhoto(user: UserEvent, slot: string): Promise<void> {
  await user.click(screen.getByRole('button', { name: `Photo ${slot}` }));
  await user.click(
    within(screen.getByRole('dialog')).getByRole('button', { name: 'Remove' }),
  );
}

beforeEach(() => {
  localStorage.clear();
  signIn();
  vi.stubGlobal('Image', DecodedImage);
  store.dispatch(uploadReset());
  const notification = store.getState().notifications;
  if (notification) {
    store.dispatch(deleteMessage(notification.id));
  }
});

afterEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

describe('entry edit', () => {
  it('opens the form on the entered details and photographs', async () => {
    const adapter = editApi();
    open(editPath);
    await screen.findByRole('button', { name: 'Save changes' });

    expect(
      screen.getByRole('heading', { level: 1, name: 'Edit entry' }),
    ).toBeInTheDocument();
    expect(document.title).toBe('Edit entry · Rola');
    expect(screen.getByText(contest.title)).toBeInTheDocument();
    expect(screen.getByRole('textbox', { name: /first name/i })).toHaveValue(
      'Ana',
    );
    expect(screen.getByRole('textbox', { name: /last name/i })).toHaveValue(
      'Novak',
    );
    expect(
      screen.getByRole('textbox', { name: 'Title of photo 01' }),
    ).toHaveValue('Forest');
    expect(
      screen.getByRole('textbox', { name: 'Title of photo 02' }),
    ).toHaveValue('River');
    expect(screen.getByRole('img', { name: 'Photo 01' })).toHaveAttribute(
      'src',
      'https://media.example/31-thumbnail.jpg',
    );
    expect(screen.getByRole('img', { name: 'Photo 02' })).toHaveAttribute(
      'src',
      'https://media.example/32-thumbnail.jpg',
    );
    expect(
      screen.getByRole('button', { name: 'Add photo 03' }),
    ).toBeInTheDocument();
    const sets = adapter.mock.calls
      .map(([config]) => config)
      .find(({ url }) => url === '/submission-sets');
    expect(sets?.params).toEqual({ contest: 1, author: author.id });
  });

  it('saves the changed entry as a whole and returns to the list', async () => {
    let body: unknown;
    const adapter = editApi({
      'PUT /submission-sets/5': (config) => {
        body = JSON.parse(String(config.data));
        return entry;
      },
    });
    const user = userEvent.setup();
    open(editPath);
    const forest = await screen.findByRole('textbox', {
      name: 'Title of photo 01',
    });
    await user.clear(forest);
    await user.type(forest, 'Pine forest');
    // Replaced, the photograph keeps the entrant's title.
    await user.upload(input(0), photograph('pine_trees.jpg'));
    // Removed, the entered photograph takes its title with it.
    await removePhoto(user, '02');
    expect(
      screen.getByRole('textbox', { name: 'Title of photo 02' }),
    ).toHaveValue('');
    await user.upload(input(2), photograph('calm_lake.jpg'));
    await user.click(screen.getByRole('button', { name: 'Save changes' }));

    expect(
      await screen.findByRole('heading', {
        level: 1,
        name: 'Edit submissions',
      }),
    ).toBeInTheDocument();
    expect(window.location.pathname).toBe('/user/submissions');
    expect(screen.getByText('Your changes are saved.')).toBeInTheDocument();
    expect(
      adapter.mock.calls.filter(([config]) => config.url === '/files'),
    ).toHaveLength(2);
    expect(body).toEqual({
      author: {
        first_name: 'Ana',
        last_name: 'Novak',
        date_of_birth: null,
        school: null,
        mentor: null,
        club: null,
        distinction: null,
      },
      submissions: [
        {
          id: 11,
          theme: 2,
          title: 'Pine forest',
          description: '',
          files: [41],
        },
        { theme: 2, title: 'Calm lake', description: '', files: [42] },
      ],
    });
  });

  it('sends the entered photographs by id without uploading them', async () => {
    let body: unknown;
    const adapter = editApi({
      'PUT /submission-sets/5': (config) => {
        body = JSON.parse(String(config.data));
        return entry;
      },
    });
    const user = userEvent.setup();
    open(editPath);
    await user.type(
      await screen.findByRole('textbox', { name: 'Title of photo 02' }),
      ' bank',
    );
    await user.click(screen.getByRole('button', { name: 'Save changes' }));

    expect(await screen.findByText('Your changes are saved.')).toBeVisible();
    expect(
      adapter.mock.calls.filter(([config]) => config.url === '/files'),
    ).toHaveLength(0);
    expect(body).toMatchObject({
      submissions: [
        { id: 11, title: 'Forest', files: [31] },
        { id: 12, title: 'River bank', files: [32] },
      ],
    });
  });

  it('says so when the contest has closed', async () => {
    editApi({
      'PUT /submission-sets/5': (config) => {
        throw httpError(config, 403, {
          detail: 'This contest is not accepting entries.',
        });
      },
    });
    const user = userEvent.setup();
    open(editPath);
    await user.click(
      await screen.findByRole('button', { name: 'Save changes' }),
    );

    expect(
      await screen.findByText(
        'The contest is closed. Your changes were not saved.',
      ),
    ).toBeInTheDocument();
    expect(window.location.pathname).toBe(editPath);
    expect(
      screen.getByRole('button', { name: 'Save changes' }),
    ).toBeInTheDocument();
  });

  it('refuses to save an entry without photographs', async () => {
    const adapter = editApi();
    const user = userEvent.setup();
    open(editPath);
    await screen.findByRole('button', { name: 'Save changes' });
    for (const slot of ['01', '02']) {
      await removePhoto(user, slot);
    }
    await user.click(screen.getByRole('button', { name: 'Save changes' }));

    expect(
      await screen.findByText('Select at least one image.'),
    ).toBeInTheDocument();
    expect(
      adapter.mock.calls.filter(([config]) => config.method === 'put'),
    ).toHaveLength(0);
  });

  it('opens a series with its photographs in its slots', async () => {
    const series = contestWithTheme({ is_series: true, max_photos: 3 });
    editApi({
      'GET /contests/1': () => series,
      'GET /submission-sets': () =>
        page([
          {
            ...submissionSet,
            submissions: [
              {
                ...submission(11, 'Old town'),
                description: 'A walk',
                files: [stored(31), stored(32)],
              },
            ],
          },
        ]),
    });
    open(editPath);

    expect(
      await screen.findByRole('img', { name: 'Photo 01' }),
    ).toHaveAttribute('src', 'https://media.example/31-thumbnail.jpg');
    expect(screen.getByRole('img', { name: 'Photo 02' })).toHaveAttribute(
      'src',
      'https://media.example/32-thumbnail.jpg',
    );
    expect(
      screen.getByRole('button', { name: 'Add photo 03' }),
    ).toBeInTheDocument();
    expect(screen.getByRole('textbox', { name: /title/i })).toHaveValue(
      'Old town',
    );
    expect(screen.getByRole('textbox', { name: /description/i })).toHaveValue(
      'A walk',
    );
  });

  it("opens the contest's upload form empty, not as the edit", async () => {
    let contestLoads = 0;
    let answerUpload: (contest: Contest) => void = () => {};
    editApi({
      'GET /contests/1': () => {
        contestLoads += 1;
        return contestLoads === 1
          ? threePhotos
          : new Promise<Contest>((resolve) => {
              answerUpload = resolve;
            });
      },
    });
    open(editPath);
    await screen.findByRole('button', { name: 'Save changes' });
    travel('/contest/1/upload');

    // Until its contest loads, the upload page shows no form.
    await waitFor(() => expect(contestLoads).toBe(2));
    expect(
      screen.queryByRole('textbox', { name: 'Title of photo 01' }),
    ).not.toBeInTheDocument();
    expect(
      screen.queryByRole('button', { name: /Upload|Save changes/ }),
    ).not.toBeInTheDocument();

    act(() => answerUpload(threePhotos));
    expect(
      await screen.findByRole('button', { name: 'Upload' }),
    ).toBeInTheDocument();
    expect(
      screen.getByRole('textbox', { name: 'Title of photo 01' }),
    ).toHaveValue('');
    expect(screen.getByRole('textbox', { name: /first name/i })).toHaveValue(
      '',
    );
  });

  it('saves into the newest set that still holds entries', async () => {
    const withdrawn: SubmissionSet = {
      ...submissionSet,
      id: 9,
      submissions: [],
    };
    let saved = false;
    editApi({
      'GET /submission-sets': () => page([entry, withdrawn]),
      'PUT /submission-sets/5': () => {
        saved = true;
        return entry;
      },
    });
    const user = userEvent.setup();
    open(editPath);
    await user.type(
      await screen.findByRole('textbox', { name: 'Title of photo 02' }),
      ' bank',
    );
    await user.click(screen.getByRole('button', { name: 'Save changes' }));

    expect(await screen.findByText('Your changes are saved.')).toBeVisible();
    expect(saved).toBe(true);
  });

  it('says so when the author has only withdrawn uploads', async () => {
    editApi({
      'GET /submission-sets': () => page([{ ...entry, submissions: [] }]),
    });
    open(editPath);

    expect(
      await screen.findByText(
        'You have no entry by this author in this contest.',
      ),
    ).toBeInTheDocument();
  });

  it('says so when the author has no entry in the contest', async () => {
    editApi({ 'GET /submission-sets': () => page([]) });
    open(editPath);

    expect(
      await screen.findByText(
        'You have no entry by this author in this contest.',
      ),
    ).toBeInTheDocument();
    expect(
      screen.getByRole('heading', { level: 1, name: 'Edit entry' }),
    ).toBeInTheDocument();
  });
});
