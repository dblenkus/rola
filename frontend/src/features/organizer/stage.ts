import type { Contest } from '../../shared/api/types';
import { parseApiDate } from '../../shared/utils/formatDate';

// The stages a contest moves through, in order.
export const stages = ['upcoming', 'open', 'judging', 'published'] as const;

export type Stage = (typeof stages)[number];

// The contest's stage at `now`, by the rules of the backend's Contest model
// (rola/contests/models.py): published once `results_published`, open while
// it `accepts_entries`, in judging once it `has_closed` until then, and
// upcoming before its start. Entries close at the end date, or at the publish
// date if that comes first, so a contest whose results came before its end
// date goes from open straight to published.
export function contestStage(
  contest: Pick<Contest, 'start_date' | 'end_date' | 'publish_date'>,
  now: Date,
): Stage {
  const time = now.getTime();
  if (parseApiDate(contest.publish_date).getTime() <= time) return 'published';
  if (time < parseApiDate(contest.start_date).getTime()) return 'upcoming';
  if (time <= parseApiDate(contest.end_date).getTime()) return 'open';
  return 'judging';
}

// The translation key that names a stage's key date.
export const keyDateLabels: Record<Stage, string> = {
  upcoming: 'organizer_key_date_upcoming',
  open: 'organizer_key_date_open',
  judging: 'organizer_key_date_judging',
  published: 'organizer_key_date_published',
};

// The next date that matters in the contest's stage, or for a published
// contest the day its results came out.
export function keyDate(
  contest: Pick<Contest, 'start_date' | 'end_date' | 'publish_date'>,
  stage: Stage,
): Date {
  if (stage === 'upcoming') return parseApiDate(contest.start_date);
  if (stage === 'open') return entriesClose(contest);
  return parseApiDate(contest.publish_date);
}

// When the contest's entries close: at the end date, or when the results
// come out first.
export function entriesClose(
  contest: Pick<Contest, 'end_date' | 'publish_date'>,
): Date {
  const end = parseApiDate(contest.end_date);
  const publish = parseApiDate(contest.publish_date);
  return end.getTime() < publish.getTime() ? end : publish;
}
