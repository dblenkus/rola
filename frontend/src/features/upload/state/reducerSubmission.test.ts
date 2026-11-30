import { expect, it } from 'vitest';
import { SubmissionModel } from '../models';
import { imageStore, submissionInit, submissionUpdate } from './actions';
import reducer from './reducerSubmission';
import { getEmptyImageError } from './utils';

// A submission with room for two photographs, as the upload form opens it.
const openSubmission = (isSeries: boolean): SubmissionModel =>
  reducer(
    undefined,
    submissionInit({
      id: 0,
      imageNumber: 2,
      isChanged: false,
      isNew: true,
      isSeries,
      titleRequired: false,
      descriptionRequired: false,
    }),
  );

const selectPhotograph = (submission: SubmissionModel): SubmissionModel =>
  reducer(
    submission,
    imageStore(2, 0, 0, {
      file: new File(['jpeg'], 'harbour.jpg', { type: 'image/jpeg' }),
      url: 'blob:harbour.jpg',
      errors: getEmptyImageError(),
    }),
  );

const type = (
  submission: SubmissionModel,
  name: 'title' | 'description',
  value: string,
): SubmissionModel =>
  reducer(submission, submissionUpdate(2, 0, { name, value }));

// The fields the form marks as required and validates as such.
const required = ({ meta }: SubmissionModel) => ({
  title: meta.titleRequired,
  description: meta.descriptionRequired,
});

it('keeps the title required when it is cleared with a photograph selected', () => {
  let submission = selectPhotograph(openSubmission(false));
  submission = type(submission, 'title', 'Harbour at dawn');
  submission = type(submission, 'title', '');

  expect(required(submission)).toEqual({ title: true, description: false });
});

it('keeps both texts of a series required when its description is cleared', () => {
  let submission = selectPhotograph(openSubmission(true));
  submission = type(submission, 'description', 'Boats leaving the harbour');
  submission = type(submission, 'description', '');

  expect(required(submission)).toEqual({ title: true, description: true });
});

const choose = (
  submission: SubmissionModel,
  name: string | undefined,
): SubmissionModel =>
  reducer(
    submission,
    imageStore(2, 0, 0, {
      file:
        name === undefined
          ? undefined
          : new File(['jpeg'], name, { type: 'image/jpeg' }),
      url: name ? `blob:${name}` : '',
      errors: getEmptyImageError(),
    }),
  );

it('titles a photograph after a meaningful file name', () => {
  const submission = choose(openSubmission(false), 'harbour_at_dawn.jpg');

  expect(submission.title).toBe('Harbour at dawn');
  expect(submission.meta.isChanged).toBe(true);
});

it('takes no title from a file name a camera gave', () => {
  expect(choose(openSubmission(false), 'IMG_1234.jpg').title).toBe('');
});

it('keeps a title the entrant wrote when the photograph changes', () => {
  let submission = type(openSubmission(false), 'title', 'Morning boats');
  submission = choose(submission, 'harbour_at_dawn.jpg');
  expect(submission.title).toBe('Morning boats');

  submission = choose(submission, undefined);
  expect(submission.title).toBe('Morning boats');
});

it('changes or clears a title the file name gave with the photograph', () => {
  let submission = choose(openSubmission(false), 'harbour_at_dawn.jpg');
  submission = choose(submission, 'old-town-square.jpg');
  expect(submission.title).toBe('Old town square');

  submission = choose(submission, 'IMG_1234.jpg');
  expect(submission.title).toBe('');

  submission = choose(submission, 'harbour_at_dawn.jpg');
  submission = choose(submission, undefined);
  expect(submission.title).toBe('');
});

it('leaves the title of a series to the entrant', () => {
  expect(choose(openSubmission(true), 'harbour_at_dawn.jpg').title).toBe('');
});

// A submission as an edit form opens it, with an entered photograph.
const enteredSubmission = (title: string): SubmissionModel => {
  const submission = openSubmission(false);
  const [image] = submission.images;
  if (!image) {
    throw new Error('The submission has no slot');
  }
  return {
    ...submission,
    title,
    images: [
      {
        ...image,
        stored: {
          id: 21,
          url: 'https://media.example/21.jpg',
          thumbnail: null,
        },
      },
      ...submission.images.slice(1),
    ],
    meta: { ...submission.meta, serverId: 11, titleRequired: true },
  };
};

it('keeps the title of an entered photograph that a new file replaces', () => {
  const submission = choose(
    enteredSubmission('Morning boats'),
    'harbour_at_dawn.jpg',
  );
  expect(submission.title).toBe('Morning boats');
  expect(submission.images[0]?.stored).toBeUndefined();
});

it('clears the texts of a removed entered photograph', () => {
  const submission = choose(
    { ...enteredSubmission('Morning boats'), description: 'At dawn' },
    undefined,
  );
  expect(submission.title).toBe('');
  expect(submission.description).toBe('');
  expect(submission.images[0]?.stored).toBeUndefined();
  expect(required(submission)).toEqual({ title: false, description: false });
});

it('keeps the texts of a series when an entered photograph is removed', () => {
  const series = openSubmission(true);
  const [first, second] = series.images;
  if (!first || !second) {
    throw new Error('The series has no two slots');
  }
  const stored = (id: number) => ({
    id,
    url: `https://media.example/${id}.jpg`,
    thumbnail: null,
  });
  const entered: SubmissionModel = {
    ...series,
    title: 'Harbour',
    description: 'Boats leaving',
    images: [
      { ...first, stored: stored(21) },
      { ...second, stored: stored(22) },
    ],
    meta: { ...series.meta, serverId: 11 },
  };
  const submission = choose(entered, undefined);
  expect(submission.title).toBe('Harbour');
  expect(submission.description).toBe('Boats leaving');
});

it('counts an entered photograph as a photograph that needs a title', () => {
  const submission = type(enteredSubmission('Morning boats'), 'title', '');
  expect(required(submission)).toEqual({ title: true, description: false });
});
