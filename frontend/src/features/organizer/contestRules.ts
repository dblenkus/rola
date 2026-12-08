import type { Contest } from '../../shared/api/types';
import { parseApiDate } from '../../shared/utils/formatDate';
import { maxFileMegabytes, maxLongEdge, megabyte } from '../upload';
import type { Stage } from './stage';

// A contest as its form holds it: the dates are null until the organizer
// gives a complete moment, and a photograph limit is null while it is
// unset. The file size is in bytes, the edges in pixels.
export interface ContestDraft {
  title: string;
  description: string;
  start_date: Date | null;
  end_date: Date | null;
  publish_date: Date | null;
  date_of_birth_required: boolean;
  club_visible: boolean;
  club_required: boolean;
  school_visible: boolean;
  school_required: boolean;
  max_file_size: number | null;
  min_long_edge: number | null;
  max_long_edge: number | null;
  min_short_edge: number | null;
}

export type ContestDraftField = keyof ContestDraft;

// A new contest before the organizer fills it in.
export const emptyContestDraft: ContestDraft = {
  title: '',
  description: '',
  start_date: null,
  end_date: null,
  publish_date: null,
  date_of_birth_required: false,
  club_visible: false,
  club_required: false,
  school_visible: false,
  school_required: false,
  max_file_size: null,
  min_long_edge: null,
  max_long_edge: null,
  min_short_edge: null,
};

// The translation key of each field's problem.
export type ContestDraftErrors = Partial<Record<ContestDraftField, string>>;

export const dateFields = ['start_date', 'end_date', 'publish_date'] as const;

export type DateField = (typeof dateFields)[number];

// What the upload form asks of entrants.
export const entrantFields = [
  'date_of_birth_required',
  'club_visible',
  'club_required',
  'school_visible',
  'school_required',
] as const;

// The limits a photograph for the contest must meet.
export const photoLimitFields = [
  'max_file_size',
  'min_long_edge',
  'max_long_edge',
  'min_short_edge',
] as const;

export type PhotoLimitField = (typeof photoLimitFields)[number];

export const contestDraftFields: readonly ContestDraftField[] = [
  'title',
  'description',
  ...dateFields,
  ...entrantFields,
  ...photoLimitFields,
];

// The fields that may change in each stage, by the server's update_contest
// (rola/contests/services.py): the title and the description always, a date
// until it is reached, and the entrant details and photograph limits until
// the contest starts.
// So no change can move a contest back to an earlier stage.
const editableByStage: Record<Stage, readonly ContestDraftField[]> = {
  upcoming: contestDraftFields,
  open: ['title', 'description', 'end_date', 'publish_date'],
  judging: ['title', 'description', 'publish_date'],
  published: ['title', 'description'],
};

export function editableContestFields(
  stage: Stage,
): ReadonlySet<ContestDraftField> {
  return new Set(editableByStage[stage]);
}

function storedFlag(contest: Contest, field: (typeof entrantFields)[number]) {
  const value = contest[field];
  // The API always sends the flags; its schema marks them optional only
  // because the model gives them a default.
  if (value === undefined) {
    throw new Error(`The contest ${contest.id} came without ${field}`);
  }
  return value;
}

function storedLimit(contest: Contest, field: PhotoLimitField) {
  const value = contest[field];
  // The API always sends the limits, null while one is unset.
  if (value === undefined) {
    throw new Error(`The contest ${contest.id} came without ${field}`);
  }
  return value;
}

// The form's draft of a stored contest. A contest without a description
// has an empty one.
export function contestDraft(contest: Contest): ContestDraft {
  return {
    title: contest.title,
    description: contest.description ?? '',
    start_date: parseApiDate(contest.start_date),
    end_date: parseApiDate(contest.end_date),
    publish_date: parseApiDate(contest.publish_date),
    date_of_birth_required: storedFlag(contest, 'date_of_birth_required'),
    club_visible: storedFlag(contest, 'club_visible'),
    club_required: storedFlag(contest, 'club_required'),
    school_visible: storedFlag(contest, 'school_visible'),
    school_required: storedFlag(contest, 'school_required'),
    max_file_size: storedLimit(contest, 'max_file_size'),
    min_long_edge: storedLimit(contest, 'min_long_edge'),
    max_long_edge: storedLimit(contest, 'max_long_edge'),
    min_short_edge: storedLimit(contest, 'min_short_edge'),
  };
}

function sameValue(
  a: ContestDraft[ContestDraftField],
  b: ContestDraft[ContestDraftField],
): boolean {
  if (a instanceof Date && b instanceof Date) {
    return a.getTime() === b.getTime();
  }
  return a === b;
}

// The fields whose values in the draft differ from the stored ones, in the
// order of contestDraftFields.
export function changedContestFields(
  stored: ContestDraft,
  draft: ContestDraft,
): ContestDraftField[] {
  return contestDraftFields.filter(
    (field) => !sameValue(stored[field], draft[field]),
  );
}

function copyField<Field extends ContestDraftField>(
  to: ContestDraft,
  from: ContestDraft,
  field: Field,
): void {
  to[field] = from[field];
}

// The draft once a save answers with the stored contest: the stored values,
// except in the fields that the organizer changed after the save sent
// `sent`, which keep the `current` draft's values to be saved next.
export function keepLaterChanges(
  stored: ContestDraft,
  sent: ContestDraft,
  current: ContestDraft,
): ContestDraft {
  const draft = { ...stored };
  for (const field of changedContestFields(sent, current)) {
    copyField(draft, current, field);
  }
  return draft;
}

// A required club or school must also be asked for: the upload form
// requires a required detail even where it hides it.
function checkVisibility(draft: ContestDraft, errors: ContestDraftErrors) {
  if (draft.club_required && !draft.club_visible) {
    errors.club_required = 'organizer_error_club_hidden';
  }
  if (draft.school_required && !draft.school_visible) {
    errors.school_required = 'organizer_error_school_hidden';
  }
}

// The longest long edge that a photograph for the contest may have: its own
// maximum, or the hard limit while it sets none.
function longestEdge(draft: ContestDraft): number {
  return draft.max_long_edge ?? maxLongEdge;
}

// The figures that the photograph limits' errors name: the hard limits, the
// size in MB, and the longest long edge the draft allows.
export function photoLimitFigures(draft: ContestDraft) {
  return {
    size: maxFileMegabytes,
    maxEdge: maxLongEdge,
    longestEdge: longestEdge(draft),
  };
}

// The photograph limits by the server's photo_limit_errors
// (rola/contests/models.py): a maximum within the upload's hard limit, and a
// minimum no larger than the longest long edge.
function checkPhotoLimits(draft: ContestDraft, errors: ContestDraftErrors) {
  if (
    draft.max_file_size !== null &&
    draft.max_file_size > maxFileMegabytes * megabyte
  ) {
    errors.max_file_size = 'organizer_error_max_file_size';
  }
  if (draft.max_long_edge !== null && draft.max_long_edge > maxLongEdge) {
    errors.max_long_edge = 'organizer_error_max_long_edge';
  }
  const longest = longestEdge(draft);
  if (draft.min_long_edge !== null && draft.min_long_edge > longest) {
    errors.min_long_edge = 'organizer_error_min_long_edge';
  }
  if (draft.min_short_edge !== null && draft.min_short_edge > longest) {
    errors.min_short_edge = 'organizer_error_min_short_edge';
  }
}

// Checks a new contest by the rules that the server's create_contest
// (rola/contests/services.py) applies, so the form can name the problem in
// the interface's language before it sends anything: the end in the future
// (the start may have passed, so that entries open at once), the end after
// the start, the results no earlier than the end, a required club or school
// also asked for, and the photograph limits. As on the server, the order of the dates is checked
// only once the end is in the future. Returns no entries for a contest the
// server accepts by these rules.
export function validateContestDraft(
  draft: ContestDraft,
  now: Date,
): ContestDraftErrors {
  const errors: ContestDraftErrors = {};
  if (!draft.title.trim()) {
    errors.title = 'organizer_error_title_required';
  }
  const { start_date: start, end_date: end, publish_date: publish } = draft;
  for (const [field, value] of [
    ['start_date', start],
    ['end_date', end],
    ['publish_date', publish],
  ] as const) {
    if (value === null) errors[field] = 'organizer_error_date_required';
  }
  if (end !== null && end.getTime() <= now.getTime()) {
    errors.end_date = 'organizer_error_end_in_future';
  } else if (start !== null && end !== null && publish !== null) {
    if (start.getTime() >= end.getTime()) {
      errors.end_date = 'organizer_error_end_after_start';
    }
    if (end.getTime() > publish.getTime()) {
      errors.publish_date = 'organizer_error_publish_after_end';
    }
  }
  checkVisibility(draft, errors);
  checkPhotoLimits(draft, errors);
  return errors;
}

// Checks a change to a stored contest by the rules that the server's
// update_contest applies, so the form can name the problem in the
// interface's language first. Only a changed end or publish date is
// checked against now: it must be in the future. A changed start may have
// passed, which opens entries at once. Each pair of dates that a change touches must
// stay in order, the start before the end and the end no later than the
// results, which is checked once the changed dates pass their own check;
// the error goes to the date that changed, or to the later one when both
// did, as on the server. The photograph limits are checked when any of them
// changed, as on the server, so a contest whose limits a lowered hard limit
// has overtaken keeps its other values editable. Which fields the stage
// leaves open is not checked here: the form does not let the others change.
export function validateContestChanges(
  stored: ContestDraft,
  draft: ContestDraft,
  now: Date,
): ContestDraftErrors {
  const errors: ContestDraftErrors = {};
  if (!draft.title.trim()) {
    errors.title = 'organizer_error_title_required';
  }
  const changed = new Set(changedContestFields(stored, draft));
  for (const field of dateFields) {
    if (!changed.has(field)) continue;
    const value = draft[field];
    if (value === null) {
      errors[field] = 'organizer_error_date_required';
    } else if (field !== 'start_date' && value.getTime() <= now.getTime()) {
      errors[field] = 'organizer_error_date_in_future';
    }
  }
  const { start_date: start, end_date: end, publish_date: publish } = draft;
  const datesPass = dateFields.every((field) => errors[field] === undefined);
  if (datesPass && start !== null && end !== null && publish !== null) {
    if (start.getTime() >= end.getTime()) {
      if (changed.has('end_date')) {
        errors.end_date = 'organizer_error_end_after_start';
      } else if (changed.has('start_date')) {
        errors.start_date = 'organizer_error_start_before_end';
      }
    }
    if (end.getTime() > publish.getTime()) {
      if (changed.has('publish_date')) {
        errors.publish_date = 'organizer_error_publish_after_end';
      } else if (changed.has('end_date')) {
        errors.end_date ??= 'organizer_error_end_before_publish';
      }
    }
  }
  checkVisibility(draft, errors);
  if (photoLimitFields.some((field) => changed.has(field))) {
    checkPhotoLimits(draft, errors);
  }
  return errors;
}
