import type { DailySubmissions } from '../../shared/api/types';
import { parseApiDate } from '../../shared/utils/formatDate';

// A calendar day of a contest and the submissions made on it.
export interface SubmissionDay {
  // Local midnight of the day.
  day: Date;
  submissions: number;
}

// The calendar day of the moment, as local midnight.
function calendarDay(moment: Date): Date {
  return new Date(moment.getFullYear(), moment.getMonth(), moment.getDate());
}

function nextDay(day: Date): Date {
  return new Date(day.getFullYear(), day.getMonth(), day.getDate() + 1);
}

function dayKey(day: Date): string {
  const month = String(day.getMonth() + 1).padStart(2, '0');
  const date = String(day.getDate()).padStart(2, '0');
  return `${day.getFullYear()}-${month}-${date}`;
}

// Every day from the day of `from` to the day of `to`, each with its
// submissions, 0 on a day the API leaves out. The API counts days in the
// server's time zone and the range is in the browser's, so a day of the
// API's outside the range widens it rather than being dropped. Empty when
// `to` comes before `from` and the API has no day.
export function submissionDays(
  daily: readonly DailySubmissions[],
  from: Date,
  to: Date,
): SubmissionDay[] {
  const counts = new Map<string, number>();
  let first = calendarDay(from);
  let last = calendarDay(to);
  for (const { date, submissions } of daily) {
    const day = parseApiDate(date);
    const key = dayKey(day);
    if (counts.has(key)) {
      throw new Error(`The daily submissions list ${date} twice`);
    }
    counts.set(key, submissions);
    if (day < first) first = day;
    if (day > last) last = day;
  }
  const days: SubmissionDay[] = [];
  for (let day = first; day <= last; day = nextDay(day)) {
    days.push({ day, submissions: counts.get(dayKey(day)) ?? 0 });
  }
  return days;
}

// The top of a count axis for the highest count: the next of 1, 2 or 5
// times a power of ten, so the axis ends on a round number.
export function axisMax(highest: number): number {
  if (highest <= 1) return 1;
  const power = 10 ** Math.floor(Math.log10(highest));
  const step = [1, 2, 5, 10].find((factor) => factor * power >= highest);
  if (step === undefined) {
    throw new Error(`No axis step for ${highest}`);
  }
  return step * power;
}
