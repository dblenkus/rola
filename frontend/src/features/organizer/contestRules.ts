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

// The translation key of each field's problem.
export type ContestDraftErrors = Partial<Record<ContestDraftField, string>>;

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
  if (draft.club_required && !draft.club_visible) {
    errors.club_required = 'organizer_error_club_hidden';
  }
  if (draft.school_required && !draft.school_visible) {
    errors.school_required = 'organizer_error_school_hidden';
  }
  return errors;
}
