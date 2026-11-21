import type { Contest } from '../../shared/api/types';
import { parseApiDate } from '../../shared/utils/formatDate';
import type { Stage } from './stage';

// A contest as its form holds it: the dates are null until the organizer
// gives a complete moment.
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

export const contestDraftFields: readonly ContestDraftField[] = [
  'title',
  'description',
  ...dateFields,
  ...entrantFields,
];

// The fields that may change in each stage, by the server's update_contest
// (rola/contests/services.py): the title and the description always, a date
// until it is reached, and the entrant details until the contest starts.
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

// Checks a new contest by the rules that the server's create_contest
// (rola/contests/services.py) applies, so the form can name the problem in
// the interface's language before it sends anything: the end in the future
// (the start may have passed, so that entries open at once), the end after
// the start, the results no earlier than the end, and a required club or
// school also asked for. As on the server, the order of the dates is checked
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
// did, as on the server. Which fields the stage leaves open is not checked
// here: the form does not let the others change.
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
  return errors;
}
