import { fireEvent, screen, waitFor, within } from '@testing-library/react';
import userEvent, { type UserEvent } from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import '../../../app/i18n/config';
import store from '../../../app/store';
import { serveApi, signIn } from '../../../test/api';
import { open } from '../../../test/app';
import { apiDateTime, contest, contestWithTheme } from '../../../test/fixtures';
import type { Contest } from '../../../shared/api/types';
import { formatDate } from '../../../shared/utils/formatDate';
import { uploadReset } from '../state/actions';

// The pixel size the next decoded photograph has; jsdom decodes nothing.
let decodedSize = { width: 3000, height: 2000 };

class DecodedImage {
  width = decodedSize.width;
  height = decodedSize.height;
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

// A date `days` from today as the API sends a date-only value.
function inDays(days: number): string {
  const date = new Date();
  date.setDate(date.getDate() + days);
  const month = String(date.getMonth() + 1).padStart(2, '0');
  const day = String(date.getDate()).padStart(2, '0');
  return `${date.getFullYear()}-${month}-${day}`;
}

function photograph(name: string): File {
  return new File(['jpeg'], name, { type: 'image/jpeg' });
}

function openForm(served: Contest = contest): void {
  serveApi({ 'GET /contests/1': () => served });
  open('/contest/1/upload');
}

// The card of a photograph slot, by its position in the theme's grid.
function row(index: number): HTMLElement {
  const rows = within(screen.getByRole('main')).getAllByRole('listitem');
  const found = rows[index];
  if (!found) {
    throw new Error(`There is no photo card ${index}`);
  }
  return found;
}

beforeEach(() => {
  localStorage.clear();
  signIn();
  decodedSize = { width: 3000, height: 2000 };
  vi.stubGlobal('Image', DecodedImage);
  store.dispatch(uploadReset());
});

afterEach(() => {
  vi.unstubAllGlobals();
});

describe('upload page header', () => {
  it('names the page by the contest and links back to it', async () => {
    openForm();
    const heading = await screen.findByRole('heading', {
      level: 1,
      name: contest.title,
    });
    expect(heading).toBeInTheDocument();
    expect(screen.getAllByRole('heading', { level: 1 })).toHaveLength(1);
    await waitFor(() => expect(document.title).toBe(`${contest.title} · Rola`));
    expect(
      screen.getByRole('link', { name: 'Back to contest' }),
    ).toHaveAttribute('href', '/contest/1/details');
  });

  it('says when entries close and how many days are left', async () => {
    const endDate = inDays(12);
    openForm({ ...contest, end_date: endDate });
    await screen.findByRole('heading', { level: 1, name: contest.title });
    const [year, month, day] = endDate.split('-').map(Number);
    // The page writes the date with no-break spaces, which text matching
    // reads as spaces.
    const date = formatDate(
      new Date(year ?? 0, (month ?? 1) - 1, day ?? 1),
      'en',
    ).replace(/\s/g, ' ');
    const deadline = screen.getByText('Entries close', { exact: false });
    expect(deadline).toHaveTextContent(`Entries close ${date} · 12 days left`);
    expect(within(deadline).getByText(date).tagName).toBe('STRONG');
  });
});

// The API sends the closing moment as a date-time; just before and just after
// local midnight it names the local calendar day, whatever day the instant
// falls on in UTC.
describe.each(['offset', 'utc'] as const)(
  'upload page header with a closing date-time in %s time',
  (form) => {
    it.each([
      ['before midnight', 12, 23, 59, 59],
      ['after midnight', 13, 0, 0, 30],
    ])(
      'says the local closing day %s',
      async (_when, days, hours, minutes, seconds) => {
        const end = new Date();
        end.setDate(end.getDate() + days);
        end.setHours(hours, minutes, seconds, 0);
        openForm({ ...contest, end_date: apiDateTime(end, form) });
        await screen.findByRole('heading', { level: 1, name: contest.title });
        const date = formatDate(end, 'en').replace(/\s/g, ' ');
        expect(
          screen.getByText('Entries close', { exact: false }),
        ).toHaveTextContent(`Entries close ${date} · ${days} days left`);
      },
    );
  },
);

describe('theme section', () => {
  it('counts the selected photographs against the theme limit', async () => {
    const user = userEvent.setup();
    openForm();
    const theme = (
      await screen.findByRole('heading', { level: 2, name: 'Nature' })
    ).closest('section');
    if (!theme) {
      throw new Error('The theme has no section');
    }
    expect(within(theme).getByText('0 of 2 photos')).toBeInTheDocument();
    expect(
      within(theme).getByText(
        'JPEG · long edge 2500–6000 px · max. 10 MB · up to 2 photos',
      ),
    ).toBeInTheDocument();
    const [first] = screen.getAllByLabelText('Select photograph');
    if (!first) {
      throw new Error('The form has no photograph input');
    }
    await user.upload(first, photograph('harbour.jpg'));
    expect(await within(theme).findByText('1 of 2 photos')).toBeInTheDocument();
  });

  it("shows the contest's own limits and leaves out an unset minimum", async () => {
    openForm({
      ...contest,
      max_file_size: 2_621_440,
      min_long_edge: null,
      max_long_edge: 3000,
      min_short_edge: null,
    });
    expect(
      await screen.findByText(
        'JPEG · long edge up to 3000 px · max. 2.5 MB · up to 2 photos',
      ),
    ).toBeInTheDocument();
  });

  it("shows the short edge's minimum when the contest sets one", async () => {
    openForm({ ...contest, min_short_edge: 1800 });
    expect(
      await screen.findByText(
        'JPEG · long edge 2500–6000 px · short edge min. 1800 px · max. 10 MB · up to 2 photos',
      ),
    ).toBeInTheDocument();
  });

  it('lists a series under one title and description', async () => {
    openForm({
      ...contest,
      themes: contest.themes.map((theme) => ({
        ...theme,
        is_series: true,
        max_photos: 3,
      })),
    });
    expect(
      await screen.findByText(
        'JPEG · long edge 2500–6000 px · max. 10 MB · a series of 2 to 3 photos',
      ),
    ).toBeInTheDocument();
    expect(screen.getAllByLabelText('Select photograph')).toHaveLength(3);
    expect(
      screen
        .getAllByRole('textbox', { name: /title/i })
        .map((field) => field.getAttribute('name') ?? ''),
    ).toEqual(['title']);
    expect(screen.getByRole('textbox', { name: 'Title' })).toBeInTheDocument();
    expect(
      screen.getByRole('textbox', { name: 'Description' }),
    ).toBeInTheDocument();
  });
});

describe('photo card', () => {
  it('shows an empty slot with its number', async () => {
    openForm();
    const field = await screen.findByRole('textbox', {
      name: 'Title of photo 01',
    });
    const empty = row(0);
    expect(empty).toContainElement(field);
    expect(within(empty).getByText('01')).toBeInTheDocument();
    expect(
      within(empty).getByRole('button', { name: 'Add photo 01' }),
    ).toBeInTheDocument();
    expect(
      within(empty).queryByRole('img', { name: /photo/i }),
    ).not.toBeInTheDocument();
    expect(
      within(empty).queryByRole('img', { name: 'OK' }),
    ).not.toBeInTheDocument();
    expect(
      screen.getByRole('textbox', { name: 'Title of photo 02' }),
    ).toBeInTheDocument();
  });

  it('shows the selected photograph with its size and orientation', async () => {
    const user = userEvent.setup();
    openForm();
    await screen.findByRole('textbox', { name: 'Title of photo 01' });
    const [first, second] = screen.getAllByLabelText('Select photograph');
    if (!first || !second) {
      throw new Error('The form has fewer than two photograph inputs');
    }
    await user.upload(first, photograph('harbour.jpg'));
    // The first photograph decodes asynchronously; it must have decoded
    // before the next decode size applies.
    expect(
      await within(row(0)).findByRole('img', { name: 'Photo 01, landscape' }),
    ).toBeInTheDocument();
    expect(within(row(0)).getByText('3000 × 2000 px')).toBeInTheDocument();
    decodedSize = { width: 2000, height: 3000 };
    await user.upload(second, photograph('tower.jpg'));

    expect(
      await within(row(0)).findByRole('img', { name: 'Photo 01, landscape' }),
    ).toBeInTheDocument();
    expect(within(row(0)).getByText('3000 × 2000 px')).toBeInTheDocument();
    expect(
      await within(row(1)).findByRole('img', { name: 'Photo 02, portrait' }),
    ).toBeInTheDocument();
    expect(within(row(1)).getByText('2000 × 3000 px')).toBeInTheDocument();
    // Changed and removed from the preview; the card shows only the photo.
    expect(
      within(row(0)).queryByRole('button', { name: 'Change' }),
    ).not.toBeInTheDocument();
    expect(
      within(row(0)).queryByRole('button', { name: 'Remove' }),
    ).not.toBeInTheDocument();
  });

  it('marks a titled photograph within the limits as OK', async () => {
    const user = userEvent.setup();
    openForm();
    const title = await screen.findByRole('textbox', {
      name: 'Title of photo 01',
    });
    const [first] = screen.getAllByLabelText('Select photograph');
    if (!first) {
      throw new Error('The form has no photograph input');
    }
    await user.upload(first, photograph('IMG_0001.jpg'));
    await within(row(0)).findByRole('img', { name: 'Photo 01, landscape' });
    expect(
      within(row(0)).queryByRole('img', { name: 'OK' }),
    ).not.toBeInTheDocument();

    await user.type(title, 'Harbour at dawn');
    expect(within(row(0)).getByRole('img', { name: 'OK' })).toBeInTheDocument();
  });

  it('titles a photograph after its file name', async () => {
    const user = userEvent.setup();
    openForm();
    const title = await screen.findByRole('textbox', {
      name: 'Title of photo 01',
    });
    const [first] = screen.getAllByLabelText('Select photograph');
    if (!first) {
      throw new Error('The form has no photograph input');
    }
    await user.upload(first, photograph('harbour_at_dawn.jpg'));

    await waitFor(() => expect(title).toHaveValue('Harbour at dawn'));
    expect(within(row(0)).getByRole('img', { name: 'OK' })).toBeInTheDocument();
  });

  it('marks no photograph outside the limits as OK', async () => {
    const user = userEvent.setup();
    decodedSize = { width: 1600, height: 1067 };
    openForm();
    const title = await screen.findByRole('textbox', {
      name: 'Title of photo 01',
    });
    const [first] = screen.getAllByLabelText('Select photograph');
    if (!first) {
      throw new Error('The form has no photograph input');
    }
    await user.upload(first, photograph('small.jpg'));
    await user.type(title, 'Small harbour');
    expect(await within(row(0)).findByText('1600 × 1067 px')).toBeVisible();
    expect(
      within(row(0)).queryByRole('img', { name: 'OK' }),
    ).not.toBeInTheDocument();
  });

  it('marks a missing title on its field', async () => {
    const user = userEvent.setup();
    openForm();
    await user.type(
      await screen.findByRole('textbox', { name: /first name/i }),
      'Ana',
    );
    await user.type(
      screen.getByRole('textbox', { name: /last name/i }),
      'Novak',
    );
    const [first] = screen.getAllByLabelText('Select photograph');
    if (!first) {
      throw new Error('The form has no photograph input');
    }
    await user.upload(first, photograph('IMG_0001.jpg'));
    await within(row(0)).findByRole('img', { name: 'Photo 01, landscape' });
    await user.click(screen.getByRole('button', { name: 'Upload' }));

    const title = await screen.findByRole('textbox', {
      name: 'Title of photo 01',
      description: 'Please enter title.',
    });
    expect(title).toHaveAttribute('aria-invalid', 'true');
    expect(
      within(row(0)).queryByRole('img', { name: 'OK' }),
    ).not.toBeInTheDocument();
  });

  describe('in a series', () => {
    const series: Contest = {
      ...contest,
      themes: contest.themes.map((theme) => ({
        ...theme,
        is_series: true,
        max_photos: 3,
      })),
    };

    async function selectPhotographs(count: number): Promise<UserEvent> {
      const user = userEvent.setup();
      openForm(series);
      await screen.findByRole('textbox', { name: 'Title' });
      const inputs = screen.getAllByLabelText('Select photograph');
      for (const [index, input] of inputs.slice(0, count).entries()) {
        await user.upload(input, photograph(`series-${index}.jpg`));
        await within(row(index)).findByText('3000 × 2000 px');
      }
      return user;
    }

    it('marks no row OK while the series has too few photographs', async () => {
      const user = await selectPhotographs(1);
      await user.type(screen.getByRole('textbox', { name: 'Title' }), 'Pier');
      await user.type(
        screen.getByRole('textbox', { name: 'Description' }),
        'Three views of the pier.',
      );

      expect(
        within(row(0)).queryByRole('img', { name: 'OK' }),
      ).not.toBeInTheDocument();
    });

    it('marks no row OK while the series has no title', async () => {
      const user = await selectPhotographs(2);
      await user.type(
        screen.getByRole('textbox', { name: 'Description' }),
        'Three views of the pier.',
      );

      expect(
        within(row(0)).queryByRole('img', { name: 'OK' }),
      ).not.toBeInTheDocument();
      expect(
        within(row(1)).queryByRole('img', { name: 'OK' }),
      ).not.toBeInTheDocument();
    });

    it('marks no row OK while the series has no description', async () => {
      const user = await selectPhotographs(2);
      await user.type(screen.getByRole('textbox', { name: 'Title' }), 'Pier');

      expect(
        within(row(0)).queryByRole('img', { name: 'OK' }),
      ).not.toBeInTheDocument();
    });

    it('marks each photograph of a complete series OK', async () => {
      const user = await selectPhotographs(2);
      await user.type(screen.getByRole('textbox', { name: 'Title' }), 'Pier');
      await user.type(
        screen.getByRole('textbox', { name: 'Description' }),
        'Three views of the pier.',
      );

      expect(
        within(row(0)).getByRole('img', { name: 'OK' }),
      ).toBeInTheDocument();
      expect(
        within(row(1)).getByRole('img', { name: 'OK' }),
      ).toBeInTheDocument();
      expect(
        within(row(2)).queryByRole('img', { name: 'OK' }),
      ).not.toBeInTheDocument();
    });
  });

  it('puts a file problem beside the action that fixes it', async () => {
    const user = userEvent.setup();
    decodedSize = { width: 1600, height: 1067 };
    openForm();
    const title = await screen.findByRole('textbox', {
      name: 'Title of photo 01',
    });
    const [first] = screen.getAllByLabelText('Select photograph');
    if (!first) {
      throw new Error('The form has no photograph input');
    }
    await user.upload(first, photograph('small.jpg'));
    await user.type(title, 'Small harbour');
    await user.click(screen.getByRole('button', { name: 'Upload' }));

    expect(
      await within(row(0)).findByRole('button', {
        name: 'Change',
        description: 'Long edge should be at least 2500px.',
      }),
    ).toBeInTheDocument();
    expect(title).not.toHaveAttribute('aria-invalid');
    expect(
      screen.getByText('Please fix errors before uploading.'),
    ).toBeInTheDocument();
  });
});

it("refuses a photograph outside the contest's own limits before uploading", async () => {
  const user = userEvent.setup();
  decodedSize = { width: 3000, height: 1600 };
  openForm({ ...contest, min_long_edge: null, min_short_edge: 1800 });
  const title = await screen.findByRole('textbox', {
    name: 'Title of photo 01',
  });
  const [first] = screen.getAllByLabelText('Select photograph');
  if (!first) {
    throw new Error('The form has no photograph input');
  }
  await user.upload(first, photograph('narrow.jpg'));
  await user.type(title, 'Narrow harbour');
  await user.click(screen.getByRole('button', { name: 'Upload' }));

  expect(
    await within(row(0)).findByRole('button', {
      name: 'Change',
      description: 'Short edge should be at least 1800px.',
    }),
  ).toBeInTheDocument();
  expect(
    within(row(0)).queryByRole('img', { name: 'OK' }),
  ).not.toBeInTheDocument();
});

describe('adding several photographs', () => {
  // The theme's section, found by its heading.
  async function themeSection(name: string): Promise<HTMLElement> {
    const heading = await screen.findByRole('heading', { level: 2, name });
    const section = heading.closest('section');
    if (!section) {
      throw new Error(`The theme ${name} has no section`);
    }
    return section;
  }

  // Waits until each slot of the theme, from 01, holds the photograph or is
  // empty, as listed.
  async function expectSlots(
    section: HTMLElement,
    filled: boolean[],
  ): Promise<void> {
    for (const [index, isFilled] of filled.entries()) {
      const slot = String(index + 1).padStart(2, '0');
      if (isFilled) {
        expect(
          await within(section).findByRole('button', {
            name: `Photo ${slot}, landscape`,
          }),
        ).toBeInTheDocument();
      } else {
        expect(
          within(section).getByRole('button', { name: `Add photo ${slot}` }),
        ).toBeInTheDocument();
      }
    }
  }

  function drop(target: HTMLElement, files: File[]): void {
    fireEvent.drop(target, { dataTransfer: { files, types: ['Files'] } });
  }

  it('fills the slots in order from the file picker', async () => {
    const user = userEvent.setup();
    openForm(contestWithTheme({ max_photos: 4 }));
    const section = await themeSection('Nature');
    await user.upload(within(section).getByLabelText('Add photos'), [
      photograph('one.jpg'),
      photograph('two.jpg'),
      photograph('three.jpg'),
    ]);

    await expectSlots(section, [true, true, true, false]);
    expect(within(section).getByText('3 of 4 photos')).toBeInTheDocument();
    expect(within(section).queryByRole('alert')).not.toBeInTheDocument();
  });

  it('says how many photographs did not fit until the next add', async () => {
    const user = userEvent.setup();
    openForm(contestWithTheme({ max_photos: 4 }));
    const section = await themeSection('Nature');
    const input = within(section).getByLabelText('Add photos');
    await user.upload(
      input,
      ['1', '2', '3', '4', '5', '6'].map((name) => photograph(`${name}.jpg`)),
    );

    await expectSlots(section, [true, true, true, true]);
    expect(within(section).getByRole('alert')).toHaveTextContent(
      '2 photos were not added: this theme takes up to 4.',
    );

    await user.click(within(row(1)).getByRole('button', { name: /^Photo 02/ }));
    await user.click(
      within(screen.getByRole('dialog')).getByRole('button', {
        name: 'Remove',
      }),
    );
    await user.upload(input, photograph('again.jpg'));
    await expectSlots(section, [true, true, true, true]);
    expect(within(section).queryByRole('alert')).not.toBeInTheDocument();
  });

  it('fills a dropped-on slot and the empty slots after it', async () => {
    openForm(contestWithTheme({ max_photos: 4 }));
    const section = await themeSection('Nature');
    drop(within(section).getByRole('button', { name: 'Add photo 02' }), [
      photograph('two.jpg'),
      photograph('three.jpg'),
    ]);

    await expectSlots(section, [false, true, true, false]);
  });

  it('fills the empty slots before a dropped-on slot last', async () => {
    openForm(contestWithTheme({ max_photos: 4 }));
    const section = await themeSection('Nature');
    drop(within(section).getByRole('button', { name: 'Add photo 03' }), [
      photograph('three.jpg'),
      photograph('four.jpg'),
      photograph('one.jpg'),
    ]);

    await expectSlots(section, [true, false, true, true]);
    expect(within(section).queryByRole('alert')).not.toBeInTheDocument();
  });

  it('fills the empty slots from the first on a drop beside them', async () => {
    const user = userEvent.setup();
    openForm(contestWithTheme({ max_photos: 4 }));
    const section = await themeSection('Nature');
    const [first] = within(section).getAllByLabelText('Select photograph');
    if (!first) {
      throw new Error('The theme has no photograph input');
    }
    await user.upload(first, photograph('one.jpg'));
    await expectSlots(section, [true, false, false, false]);

    drop(within(section).getByRole('heading', { name: 'Nature' }), [
      photograph('two.jpg'),
      photograph('three.jpg'),
    ]);
    await expectSlots(section, [true, true, true, false]);
  });

  it('takes every dropped file and names the ones that are not JPEGs', async () => {
    const user = userEvent.setup();
    openForm(contestWithTheme({ max_photos: 2 }));
    await user.type(
      await screen.findByRole('textbox', { name: /first name/i }),
      'Ana',
    );
    await user.type(
      screen.getByRole('textbox', { name: /last name/i }),
      'Novak',
    );
    const section = await themeSection('Nature');
    drop(section, [
      new File(['pdf'], 'rules.pdf', { type: 'application/pdf' }),
      new File(['png'], 'harbour.png', { type: 'image/png' }),
    ]);
    await expectSlots(section, [true, true]);
    await user.click(screen.getByRole('button', { name: 'Upload' }));

    for (const index of [0, 1]) {
      expect(
        await within(row(index)).findByRole('button', {
          name: 'Change',
          description: 'File must be in JPEG format.',
        }),
      ).toBeInTheDocument();
    }
  });

  it('keeps a photograph dropped outside the themes from opening', async () => {
    openForm(contestWithTheme({ max_photos: 2 }));
    const field = await screen.findByRole('textbox', { name: /first name/i });
    const opened = fireEvent.drop(field, {
      dataTransfer: { files: [photograph('one.jpg')], types: ['Files'] },
    });

    expect(opened).toBe(false);
    await expectSlots(await themeSection('Nature'), [false, false]);
  });

  it('keeps a photograph dropped beside the upload column from opening', async () => {
    openForm(contestWithTheme({ max_photos: 2 }));
    const section = await themeSection('Nature');
    const dataTransfer = {
      files: [photograph('one.jpg')],
      types: ['Files'],
      dropEffect: 'copy',
    };

    expect(fireEvent.dragOver(document.body, { dataTransfer })).toBe(false);
    // The pointer says the files cannot be dropped there, as they are not.
    expect(dataTransfer.dropEffect).toBe('none');
    expect(fireEvent.drop(document.body, { dataTransfer })).toBe(false);

    fireEvent.dragOver(section, { dataTransfer });
    expect(dataTransfer.dropEffect).toBe('copy');
  });

  it('highlights only the tile that files are dragged over', async () => {
    openForm(contestWithTheme({ max_photos: 2 }));
    const section = await themeSection('Nature');
    const tile = within(section).getByRole('button', { name: 'Add photo 02' });
    const dataTransfer = { files: [photograph('one.jpg')], types: ['Files'] };

    fireEvent.dragOver(tile, { dataTransfer });
    await waitFor(() =>
      expect(tile.parentElement).toHaveAttribute('data-drop-target'),
    );
    expect(section).not.toHaveAttribute('data-drop-target');

    fireEvent.dragOver(within(section).getByText('Add photos'), {
      dataTransfer,
    });
    await waitFor(() => expect(section).toHaveAttribute('data-drop-target'));
  });

  it('leaves files dropped on the open preview out of the theme', async () => {
    const user = userEvent.setup();
    openForm(contestWithTheme({ max_photos: 4 }));
    const section = await themeSection('Nature');
    await user.upload(
      within(section).getByLabelText('Add photos'),
      photograph('one.jpg'),
    );
    await user.click(
      await within(section).findByRole('button', { name: /^Photo 01/ }),
    );
    const preview = within(screen.getByRole('dialog')).getByRole('img');
    const dataTransfer = {
      files: [photograph('two.jpg'), photograph('three.jpg')],
      types: ['Files'],
    };

    // Refused by the window, as anywhere outside the themes.
    expect(fireEvent.dragOver(preview, { dataTransfer })).toBe(false);
    expect(section).not.toHaveAttribute('data-drop-target');
    expect(fireEvent.drop(preview, { dataTransfer })).toBe(false);
    await user.keyboard('{Escape}');
    await expectSlots(section, [true, false, false, false]);
  });

  it('fills only the slots of the series it was added to', async () => {
    const user = userEvent.setup();
    const [nature] = contest.themes;
    if (!nature) {
      throw new Error('The contest has no theme');
    }
    openForm({
      ...contest,
      themes: [
        nature,
        { ...nature, id: 3, title: 'Pier', is_series: true, max_photos: 3 },
      ],
    });
    const series = await themeSection('Pier');
    await user.upload(
      within(series).getByLabelText('Add photos'),
      ['1', '2', '3', '4'].map((name) => photograph(`${name}.jpg`)),
    );

    await expectSlots(series, [true, true, true]);
    expect(within(series).getByRole('alert')).toHaveTextContent(
      '1 photo was not added: this theme takes up to 3.',
    );
    await expectSlots(await themeSection('Nature'), [false, false]);
  });
});

describe('submit bar', () => {
  it('says the upload runs while it runs', async () => {
    const user = userEvent.setup();
    serveApi({
      'GET /contests/1': () => ({ ...contest, end_date: inDays(30) }),
      // The upload never finishes in this test.
      'POST /files': () => new Promise(() => undefined),
    });
    open('/contest/1/upload');
    await user.type(
      await screen.findByRole('textbox', { name: /first name/i }),
      'Ana',
    );
    await user.type(
      screen.getByRole('textbox', { name: /last name/i }),
      'Novak',
    );
    const [first] = screen.getAllByLabelText('Select photograph');
    if (!first) {
      throw new Error('The form has no photograph input');
    }
    await user.upload(first, photograph('harbour.jpg'));
    await user.type(
      screen.getByRole('textbox', { name: 'Title of photo 01' }),
      'Harbour at dawn',
    );
    expect(
      screen.getByText(
        `You can edit or delete your entry under Edit submissions until`,
        { exact: false },
      ),
    ).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Upload' }));

    expect(
      await screen.findByRole('progressbar', { name: 'Uploading photographs' }),
    ).not.toHaveAttribute('aria-valuenow');
    expect(
      screen.queryByRole('button', { name: 'Upload' }),
    ).not.toBeInTheDocument();
  });
});
