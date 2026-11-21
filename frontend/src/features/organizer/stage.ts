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
