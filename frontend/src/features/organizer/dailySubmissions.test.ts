import { describe, expect, it } from 'vitest';
import { axisMax, submissionDays } from './dailySubmissions';

const local = (year: number, month: number, date: number, hour = 0) =>
  new Date(year, month - 1, date, hour);

const counts = (days: ReturnType<typeof submissionDays>) =>
  days.map(({ day, submissions }) => [day.getDate(), submissions]);

describe('submissionDays', () => {
  it('fills the days without submissions with zeros', () => {
    const days = submissionDays(
      [
        { date: '2031-03-02', submissions: 3 },
        { date: '2031-03-04', submissions: 1 },
      ],
      local(2031, 3, 1, 8),
      local(2031, 3, 5, 17),
    );
    expect(counts(days)).toEqual([
      [1, 0],
      [2, 3],
      [3, 0],
      [4, 1],
      [5, 0],
    ]);
    expect(days[0]?.day).toEqual(local(2031, 3, 1));
  });

  it('gives each day once across a change to summer time', () => {
    const days = submissionDays(
      [],
      local(2031, 3, 29, 12),
      local(2031, 4, 1, 12),
    );
    expect(counts(days)).toEqual([
      [29, 0],
      [30, 0],
      [31, 0],
      [1, 0],
    ]);
  });

  it('widens the range to a day of the API outside it', () => {
    const days = submissionDays(
      [
        { date: '2031-02-28', submissions: 2 },
        { date: '2031-03-03', submissions: 5 },
      ],
      local(2031, 3, 1),
      local(2031, 3, 2),
    );
    expect(counts(days)).toEqual([
      [28, 2],
      [1, 0],
      [2, 0],
      [3, 5],
    ]);
  });

  it('is empty when the range ends before it starts and there are none', () => {
    expect(submissionDays([], local(2031, 3, 5), local(2031, 3, 1))).toEqual(
      [],
    );
  });

  it('refuses a day the API lists twice', () => {
    expect(() =>
      submissionDays(
        [
          { date: '2031-03-02', submissions: 3 },
          { date: '2031-03-02', submissions: 1 },
        ],
        local(2031, 3, 1),
        local(2031, 3, 5),
      ),
    ).toThrow('2031-03-02');
  });
});

describe('axisMax', () => {
  it.each([
    [0, 1],
    [1, 1],
    [2, 2],
    [3, 5],
    [5, 5],
    [6, 10],
    [10, 10],
    [11, 20],
    [43, 50],
    [120, 200],
  ])('ends the axis for %i at %i', (highest, top) => {
    expect(axisMax(highest)).toBe(top);
  });
});
