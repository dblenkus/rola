import { expect, it } from 'vitest';
import type { SubmissionSet } from '../../../shared/api/types';
import {
  author,
  contest,
  contestWithTheme,
  submission,
  submissionSet,
} from '../../../test/fixtures';
import type { ThemeModel } from '../models';
import reducer, { uploadEdit, uploadInit, type UploadState } from './reducer';
import { submissionUpdate } from './reducerSubmission';

const owner = 'ana@example.com';

const photograph = (id: number) => ({
  id,
  created: '2026-01-01T00:00:00Z',
  modified: '2026-01-01T00:00:00Z',
  file: `https://media.example/${id}.jpg`,
  thumbnail: `https://media.example/${id}-thumbnail.jpg`,
});

const set = (
  id: number,
  submissions: SubmissionSet['submissions'],
): SubmissionSet => ({ ...submissionSet, id, submissions });

const open = (sets: SubmissionSet[], state?: UploadState, entered = contest) =>
  reducer(state, uploadEdit(entered, owner, sets));

// What each slot of a theme holds: the submission's id and texts, and the
// ids of its entered photographs.
const slots = (theme: ThemeModel | undefined) =>
  theme?.submissions.map(({ meta, title, description, images }) => ({
    id: meta.serverId,
    title,
    description,
    photos: images.map((image) => image.stored?.id),
  }));

it("fills a theme's slots with the author's submissions of all sets in order", () => {
  const state = open([
    set(6, [submission(12, 'River')]),
    set(5, [submission(11, 'Forest')]),
  ]);

  expect(slots(state.contest.themes[0])).toEqual([
    { id: 11, title: 'Forest', description: '', photos: [11] },
    { id: 12, title: 'River', description: '', photos: [12] },
  ]);
  // Edits are saved through the newest set.
  expect(state.editing).toMatchObject({ authorId: author.id, setId: 6 });
  expect(state.contest.author).toMatchObject({
    first_name: 'Ana',
    last_name: 'Novak',
  });
});

it("fills a series' slots with its photographs", () => {
  const series = contestWithTheme({ is_series: true, max_photos: 3 });
  const state = open(
    [
      set(5, [
        {
          ...submission(11, 'Old town'),
          description: 'A walk',
          files: [photograph(31), photograph(32)],
        },
      ]),
    ],
    undefined,
    series,
  );

  expect(slots(state.contest.themes[0])).toEqual([
    {
      id: 11,
      title: 'Old town',
      description: 'A walk',
      photos: [31, 32, undefined],
    },
  ]);
  expect(state.contest.themes[0]?.submissions[0]?.images[0]?.stored).toEqual({
    id: 31,
    url: 'https://media.example/31.jpg',
    thumbnail: 'https://media.example/31-thumbnail.jpg',
  });
  expect(state.contest.themes[0]?.submissions[0]?.meta).toMatchObject({
    titleRequired: true,
    descriptionRequired: true,
  });
});

it('reads the date of birth as the local calendar day', () => {
  const state = open([
    {
      ...set(5, [submission(11, 'Forest')]),
      author: { ...author, date_of_birth: '2010-03-07', club: null },
    },
  ]);
  const { date_of_birth, club } = state.contest.author;
  expect(date_of_birth?.getFullYear()).toBe(2010);
  expect(date_of_birth?.getMonth()).toBe(2);
  expect(date_of_birth?.getDate()).toBe(7);
  expect(club).toBe('');
});

it('refuses entries that the theme has no room for', () => {
  const [nature] = contest.themes;
  if (!nature) {
    throw new Error('The contest fixture has no theme');
  }
  const one = { ...contest, themes: [{ ...nature, max_photos: 1 }] };
  expect(() =>
    open(
      [set(5, [submission(11, 'Forest'), submission(12, 'River')])],
      undefined,
      one,
    ),
  ).toThrow('more submissions than the form takes');
});

const retitle = (state: UploadState, title: string): UploadState =>
  reducer(state, submissionUpdate(2, 0, { name: 'title', value: title }));

it('keeps an edit form opened again on the same entries', () => {
  const sets = [set(5, [submission(11, 'Forest')])];
  const edited = retitle(open(sets), 'Pine forest');

  const reopened = open(sets, edited);
  expect(reopened.uploadKey).toBe(edited.uploadKey);
  expect(reopened.contest.themes[0]?.submissions[0]?.title).toBe('Pine forest');
});

it('opens an upload form, an edit form and edits of other entries afresh', () => {
  const sets = [set(5, [submission(11, 'Forest')])];
  const upload = retitle(
    reducer(undefined, uploadInit(contest, owner)),
    'Dawn',
  );

  const opened = open(sets, upload);
  expect(opened.uploadKey).not.toBe(upload.uploadKey);
  expect(opened.contest.themes[0]?.submissions[0]?.title).toBe('Forest');
  const edit = retitle(opened, 'Pine forest');

  const uploadAgain = reducer(edit, uploadInit(contest, owner));
  expect(uploadAgain.editing).toBeNull();
  expect(uploadAgain.contest.themes[0]?.submissions[0]?.title).toBe('');

  // The entries changed on the server since the form opened.
  const changed = open(
    [
      set(5, [
        { ...submission(11, 'Forest'), modified: '2026-02-01T00:00:00Z' },
      ]),
    ],
    edit,
  );
  expect(changed.contest.themes[0]?.submissions[0]?.title).toBe('Forest');

  const mia = { ...author, id: 9, first_name: 'Mia' };
  const other = open(
    [
      {
        ...set(7, [{ ...submission(13, 'Street'), author: mia }]),
        author: mia,
      },
    ],
    edit,
  );
  expect(other.editing).toMatchObject({ authorId: 9, setId: 7 });
  expect(other.contest.themes[0]?.submissions[0]?.title).toBe('Street');
});
