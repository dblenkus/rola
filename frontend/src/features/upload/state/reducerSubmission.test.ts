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
