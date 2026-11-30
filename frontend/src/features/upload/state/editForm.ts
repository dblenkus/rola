import type { Author, Submission } from '../../../shared/api/types';
import type { AuthorModel, SubmissionModel, ThemeModel } from '../models';
import { requiredFields } from './reducerSubmission';
import { getEmptyAuthor } from './utils';

// The day the API sends, "2010-03-07", as the date picker gives it: local
// midnight of that calendar day.
const localDate = (day: string): Date => {
  const match = /^(\d{4})-(\d{2})-(\d{2})$/.exec(day);
  if (!match) {
    throw new Error(`Not a date: ${day}`);
  }
  const [, year, month, date] = match.map(Number);
  if (year === undefined || month === undefined || date === undefined) {
    throw new Error(`Not a date: ${day}`);
  }
  return new Date(year, month - 1, date);
};

// The author's details as the form holds them.
export const enteredAuthor = (author: Author): AuthorModel => ({
  ...getEmptyAuthor(),
  first_name: author.first_name,
  last_name: author.last_name,
  date_of_birth: author.date_of_birth ? localDate(author.date_of_birth) : null,
  school: author.school ?? '',
  mentor: author.mentor ?? '',
  club: author.club ?? '',
  distinction: author.distinction ?? '',
});

// A form submission with an entered submission's texts and photographs.
const fillSubmission = (
  slot: SubmissionModel,
  entered: Submission,
): SubmissionModel => {
  if (entered.files.length > slot.images.length) {
    throw new Error(
      `Submission ${entered.id} has more photographs than its theme takes`,
    );
  }
  const images = slot.images.map((image, index) => {
    const file = entered.files[index];
    return file === undefined
      ? image
      : {
          ...image,
          stored: {
            id: file.id,
            url: file.file,
            thumbnail: file.thumbnail ?? null,
          },
        };
  });
  const submission = {
    ...slot,
    title: entered.title ?? '',
    description: entered.description ?? '',
    images,
  };
  return {
    ...submission,
    meta: {
      ...slot.meta,
      ...requiredFields(submission),
      serverId: entered.id,
    },
  };
};

// The form's themes, as themeInit opens them, filled with the author's
// entered submissions: a theme of single photographs takes one submission
// per slot in the order they were entered, and a series' photographs fill
// its slots. Throws on entries that the themes have no room for, as when a
// theme changed after they were entered.
export const enteredThemes = (
  themes: ThemeModel[],
  submissions: Submission[],
): ThemeModel[] => {
  const ids = new Set(themes.map(({ meta }) => meta.id));
  const stray = submissions.find(({ theme }) => !ids.has(theme));
  if (stray) {
    throw new Error(`Submission ${stray.id} is in no theme of the contest`);
  }
  const ordered = [...submissions].sort((a, b) => a.id - b.id);
  return themes.map((theme) => {
    const entered = ordered.filter(({ theme: id }) => id === theme.meta.id);
    if (entered.length > theme.submissions.length) {
      throw new Error(
        `Theme ${theme.meta.id} has more submissions than the form takes`,
      );
    }
    return {
      ...theme,
      submissions: theme.submissions.map((slot, index) => {
        const submission = entered[index];
        return submission === undefined
          ? slot
          : fillSubmission(slot, submission);
      }),
    };
  });
};
