import {
  AuthorModel,
  ContestModel,
  ImageModel,
  ImageSize,
  PhotoLimits,
  SubmissionModel,
  ThemeModel,
} from '../models';
import type { Contest } from '../../../shared/api/types';

import i18next from 'i18next';

import imageReader from './imageReader';
import { anyImage, countImages } from './image';
import { asyncMap } from '../../../shared/utils/async';

interface BaseError {
  hasError: boolean;
}

interface BaseObject {
  errors: BaseError;
}

export const fileType = 'image/jpeg';
export const minSeriesImages = 2;

// The hard limits of every upload, which no contest's own limits exceed.
// They must match the backend settings ENTRIES_MAX_UPLOAD_SIZE and
// ENTRIES_MAX_UPLOAD_RESOLUTION.
export const megabyte = 1024 ** 2;
export const maxFileMegabytes = 10;
export const maxLongEdge = 6000;

// The limits a photograph for the contest must meet: its own, and the hard
// limits where it sets none. The form's rules line shows the same figures.
export const photoLimits = (contest: Contest): PhotoLimits => ({
  maxFileSize: contest.max_file_size ?? maxFileMegabytes * megabyte,
  minLongEdge: contest.min_long_edge ?? null,
  maxLongEdge: contest.max_long_edge ?? maxLongEdge,
  minShortEdge: contest.min_short_edge ?? null,
});

const hasError = (obj: BaseObject | BaseObject[]): boolean => {
  if (Array.isArray(obj)) {
    return obj.some((o) => o.errors.hasError);
  } else {
    return obj.errors.hasError;
  }
};

// What is wrong with a file before it is decoded, or null.
export const fileProblem = (file: File, limits: PhotoLimits): string | null => {
  if (file.type !== fileType) {
    return i18next.t('jpeg_required');
  }
  if (file.size > limits.maxFileSize) {
    return i18next.t('image_too_large', {
      size: limits.maxFileSize / megabyte,
    });
  }
  return null;
};

// What is wrong with a decoded photograph's edges, or null.
export const sizeProblem = (
  { width, height }: ImageSize,
  limits: PhotoLimits,
): string | null => {
  const longEdge = Math.max(width, height);
  const shortEdge = Math.min(width, height);
  if (limits.minLongEdge !== null && longEdge < limits.minLongEdge) {
    return i18next.t('long_edge_too_short', { minEdge: limits.minLongEdge });
  }
  if (longEdge > limits.maxLongEdge) {
    return i18next.t('long_edge_too_long', { maxEdge: limits.maxLongEdge });
  }
  if (limits.minShortEdge !== null && shortEdge < limits.minShortEdge) {
    return i18next.t('short_edge_too_short', { minEdge: limits.minShortEdge });
  }
  return null;
};

const validateImage = async (
  image: ImageModel,
  limits: PhotoLimits,
): Promise<ImageModel> => {
  const constructResponse = (fileError: string | null): ImageModel => ({
    ...image,
    errors: { file: fileError, hasError: !!fileError },
  });

  // An entered photograph passed the server's checks; only a chosen file is
  // checked here.
  const { file } = image;
  if (file) {
    const problem = fileProblem(file, limits);
    if (problem) {
      return constructResponse(problem);
    }

    let img: HTMLImageElement;
    try {
      img = await imageReader(file);
    } catch {
      return constructResponse(i18next.t('invalid_file'));
    }

    return constructResponse(sizeProblem(img, limits));
  }

  return constructResponse(null);
};

// The rules on a submission as a whole, which validation and the cards'
// check marks share.

// A series with photographs, but fewer than it needs.
export const tooFewSeriesImages = ({
  meta,
  images,
}: SubmissionModel): boolean =>
  meta.isSeries && anyImage(images) && countImages(images) < minSeriesImages;

export const titleMissing = ({ meta, title }: SubmissionModel): boolean =>
  meta.titleRequired && !title;

export const descriptionMissing = ({
  meta,
  description,
}: SubmissionModel): boolean => meta.descriptionRequired && !description;

const validateSubmission = async (
  submission: SubmissionModel,
  limits: PhotoLimits,
): Promise<SubmissionModel> => {
  const { title, description } = submission;
  const images = await asyncMap(submission.images, (image) =>
    validateImage(image, limits),
  );

  if ((title || description) && !anyImage(images) && images[0]) {
    images[0].errors.file = i18next.t('image_required');
    images[0].errors.hasError = true;
  }

  if (tooFewSeriesImages(submission) && images[0]) {
    images[0].errors.file = i18next.t('series_min_images', {
      count: minSeriesImages,
    });
    images[0].errors.hasError = true;
  }

  const noTitle = titleMissing(submission);
  const noDescription = descriptionMissing(submission);
  const errors = {
    description: noDescription ? i18next.t('enter_description') : null,
    title: noTitle ? i18next.t('enter_title') : null,
    hasError: hasError(images) || noDescription || noTitle,
  };

  return { meta: submission.meta, title, description, images, errors };
};

const validateTheme = async (
  theme: ThemeModel,
  limits: PhotoLimits,
): Promise<ThemeModel> => {
  const submissions = await asyncMap(theme.submissions, (submission) =>
    validateSubmission(submission, limits),
  );
  const errors = { hasError: hasError(submissions) };

  return { meta: theme.meta, submissions, errors };
};

const validateAuthor = (
  author: AuthorModel,
  initial: boolean,
  contest: ContestModel,
): AuthorModel => {
  const { first_name, last_name, date_of_birth, school, club } = author;
  const errors = {
    first_name: !first_name && !initial ? i18next.t('enter_first_name') : null,
    last_name: !last_name && !initial ? i18next.t('enter_last_name') : null,
    date_of_birth:
      contest.meta.dateOfBirthRequired && !date_of_birth && !initial
        ? i18next.t('enter_dob')
        : null,
    school:
      contest.meta.schoolRequired && !school && !initial
        ? i18next.t('enter_school')
        : null,
    mentor: null,
    club:
      contest.meta.clubRequired && !club && !initial
        ? i18next.t('enter_club')
        : null,
    distinction: null,
    hasError:
      !initial &&
      (!first_name ||
        !last_name ||
        (contest.meta.dateOfBirthRequired && !date_of_birth) ||
        (contest.meta.schoolRequired && !school) ||
        (contest.meta.clubRequired && !club)),
  };

  return { ...author, errors };
};

export default async (
  contest: ContestModel,
  initial = false,
): Promise<ContestModel> => {
  const author = validateAuthor(contest.author, initial, contest);
  const themes = await asyncMap(contest.themes, (theme) =>
    validateTheme(theme, contest.meta.photoLimits),
  );
  const missingImage =
    !initial &&
    !themes.some((theme) =>
      theme.submissions.some((submission) => anyImage(submission.images)),
    );
  const firstImage = themes[0]?.submissions[0]?.images[0];
  if (missingImage && firstImage) {
    firstImage.errors = {
      file: i18next.t('select_at_least_one_image'),
      hasError: true,
    };
  }
  const errors = {
    hasError: hasError(themes) || hasError(author) || missingImage,
  };

  return { meta: contest.meta, author, themes, errors };
};
