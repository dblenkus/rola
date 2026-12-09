import { beforeEach, describe, expect, it, vi } from 'vitest';
import i18n from '../../../app/i18n/config';
import { createAppStore } from '../../../app/store';
import {
  authorUpdate,
  imageStore,
  submissionUpdate,
  uploadInit,
} from '../state/actions';
import { getEmptyImageError } from '../state/utils';
import { contest } from '../../../test/fixtures';
import { ContestModel, PhotoLimits } from '../models';
import imageReader from './imageReader';
import validate, { fileProblem, photoLimits, sizeProblem } from './validate';

// jsdom cannot decode photographs; this one has a long edge the contest
// accepts.
vi.mock('./imageReader', () => ({ default: vi.fn() }));

beforeEach(() => {
  vi.mocked(imageReader).mockImplementation(async (file) => {
    const image = new Image(3000, 2000);
    image.src = `blob:${file.name}`;
    return image;
  });
});

// An upload form with everything else filled in: the entrant's names and
// one titled photograph, in a contest that shows the photo club field.
function filledForm(clubRequired: boolean, club: string): ContestModel {
  const store = createAppStore();
  store.dispatch(
    uploadInit(
      { ...contest, club_visible: true, club_required: clubRequired },
      'ana@example.com',
    ),
  );
  store.dispatch(authorUpdate({ name: 'first_name', value: 'Ana' }));
  store.dispatch(authorUpdate({ name: 'last_name', value: 'Novak' }));
  store.dispatch(authorUpdate({ name: 'club', value: club }));
  store.dispatch(
    imageStore(2, 0, 0, {
      file: new File(['jpeg'], 'harbour.jpg', { type: 'image/jpeg' }),
      url: 'blob:harbour.jpg',
      errors: getEmptyImageError(),
    }),
  );
  store.dispatch(
    submissionUpdate(2, 0, { name: 'title', value: 'Harbour at dawn' }),
  );
  return store.getState().upload.contest;
}

it('asks for the photo club when the contest requires it', async () => {
  const { author, errors } = await validate(filledForm(true, ''));

  expect(errors.hasError).toBe(true);
  expect(author.errors.club).toBe('Please enter the photo club.');
});

it('accepts a required photo club once it is entered', async () => {
  const { author, errors } = await validate(filledForm(true, 'Foto Ljubljana'));

  expect(author.errors.club).toBeNull();
  expect(errors.hasError).toBe(false);
});

it('accepts an empty photo club when the contest does not require it', async () => {
  const { author, errors } = await validate(filledForm(false, ''));

  expect(author.errors.club).toBeNull();
  expect(errors.hasError).toBe(false);
});

// A JPEG file of the given size in bytes.
function jpeg(size: number): File {
  return new File([new Uint8Array(size)], 'photo.jpg', { type: 'image/jpeg' });
}

// Limits with no minimum and the hard maxima, changed as given.
function limits(changes: Partial<PhotoLimits> = {}): PhotoLimits {
  return {
    maxFileSize: 5 * 1024 ** 2,
    minLongEdge: null,
    maxLongEdge: 3500,
    minShortEdge: null,
    ...changes,
  };
}

describe('photoLimits', () => {
  it('fills the hard limits in where the contest sets none', () => {
    expect(
      photoLimits({
        ...contest,
        max_file_size: null,
        min_long_edge: null,
        max_long_edge: null,
        min_short_edge: null,
      }),
    ).toEqual({
      maxFileSize: 10_485_760,
      minLongEdge: null,
      maxLongEdge: 6000,
      minShortEdge: null,
    });
  });

  it("takes the contest's own limits", () => {
    expect(
      photoLimits({
        ...contest,
        max_file_size: 2_000_000,
        min_long_edge: 1000,
        max_long_edge: 3000,
        min_short_edge: 800,
      }),
    ).toEqual({
      maxFileSize: 2_000_000,
      minLongEdge: 1000,
      maxLongEdge: 3000,
      minShortEdge: 800,
    });
  });
});

describe('fileProblem', () => {
  it('accepts a file of exactly the largest size', () => {
    expect(fileProblem(jpeg(1000), limits({ maxFileSize: 1000 }))).toBeNull();
  });

  it('refuses a file a byte above the largest size, naming it in MB', () => {
    expect(
      fileProblem(jpeg(2_621_441), limits({ maxFileSize: 2_621_440 })),
    ).toBe('Image must not be larger than 2.5MB.');
  });

  it('names a whole number of MB without decimals', () => {
    expect(fileProblem(jpeg(5_242_881), limits())).toBe(
      'Image must not be larger than 5MB.',
    );
  });

  it('names the size with a decimal comma in Slovenian', async () => {
    await i18n.changeLanguage('sl');
    try {
      expect(
        fileProblem(jpeg(2_621_441), limits({ maxFileSize: 2_621_440 })),
      ).toBe('Fotografija ne sme biti večja od 2,5 MB.');
    } finally {
      await i18n.changeLanguage('en');
    }
  });

  it('refuses a file that is not a JPEG', () => {
    const png = new File(['png'], 'photo.png', { type: 'image/png' });
    expect(fileProblem(png, limits())).toBe('File must be in JPEG format.');
  });
});

describe('sizeProblem', () => {
  it('accepts any size within the maximum when no minimum is set', () => {
    expect(sizeProblem({ width: 10, height: 1 }, limits())).toBeNull();
  });

  it('accepts a long edge of exactly the minimum, in either orientation', () => {
    const rules = limits({ minLongEdge: 2500 });
    expect(sizeProblem({ width: 2500, height: 100 }, rules)).toBeNull();
    expect(sizeProblem({ width: 100, height: 2500 }, rules)).toBeNull();
  });

  it('refuses a long edge below the minimum', () => {
    expect(
      sizeProblem({ width: 2499, height: 2000 }, limits({ minLongEdge: 2500 })),
    ).toBe('Long edge should be at least 2500px.');
  });

  it('accepts a long edge of exactly the maximum', () => {
    expect(
      sizeProblem({ width: 2000, height: 3000 }, limits({ maxLongEdge: 3000 })),
    ).toBeNull();
  });

  it('refuses a long edge above the maximum, in either orientation', () => {
    const rules = limits({ maxLongEdge: 3000 });
    expect(sizeProblem({ width: 3001, height: 2000 }, rules)).toBe(
      'Long edge should not exceed 3000px.',
    );
    expect(sizeProblem({ width: 2000, height: 3001 }, rules)).toBe(
      'Long edge should not exceed 3000px.',
    );
  });

  it('refuses a long edge above the hard limit when the contest sets none', () => {
    expect(sizeProblem({ width: 3501, height: 2000 }, limits())).toBe(
      'Long edge should not exceed 3500px.',
    );
  });

  it('accepts a short edge of exactly the minimum, in either orientation', () => {
    const rules = limits({ minShortEdge: 1500 });
    expect(sizeProblem({ width: 3000, height: 1500 }, rules)).toBeNull();
    expect(sizeProblem({ width: 1500, height: 3000 }, rules)).toBeNull();
  });

  it('refuses a short edge below the minimum, in either orientation', () => {
    const rules = limits({ minShortEdge: 1500 });
    expect(sizeProblem({ width: 3000, height: 1499 }, rules)).toBe(
      'Short edge should be at least 1500px.',
    );
    expect(sizeProblem({ width: 1499, height: 3000 }, rules)).toBe(
      'Short edge should be at least 1500px.',
    );
  });
});

it("checks the chosen photographs against the contest's limits", async () => {
  const store = createAppStore();
  store.dispatch(
    uploadInit(
      { ...contest, min_long_edge: null, min_short_edge: 2500 },
      'ana@example.com',
    ),
  );
  store.dispatch(authorUpdate({ name: 'first_name', value: 'Ana' }));
  store.dispatch(authorUpdate({ name: 'last_name', value: 'Novak' }));
  store.dispatch(
    imageStore(2, 0, 0, {
      file: new File(['jpeg'], 'harbour.jpg', { type: 'image/jpeg' }),
      url: 'blob:harbour.jpg',
      errors: getEmptyImageError(),
    }),
  );

  const { themes, errors } = await validate(store.getState().upload.contest);

  expect(errors.hasError).toBe(true);
  expect(themes[0]?.submissions[0]?.images[0]?.errors.file).toBe(
    'Short edge should be at least 2500px.',
  );
});
