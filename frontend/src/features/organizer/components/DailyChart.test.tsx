import { render, screen } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import DailyChart from './DailyChart';

const days = [
  { day: new Date(2031, 2, 1), submissions: 43 },
  { day: new Date(2031, 2, 2), submissions: 0 },
  { day: new Date(2031, 2, 3), submissions: 10 },
];

const columns = () =>
  Array.from(document.querySelectorAll('.organizer-chart__day'));

describe('daily chart', () => {
  it('runs its axis from 0 to the round number above the busiest day', () => {
    render(<DailyChart days={days} />);
    const axis = document.querySelector('.organizer-chart__axis');
    expect(
      Array.from(axis?.children ?? [], (label) => label.textContent),
    ).toEqual(['50', '0']);
  });

  it('draws each day with submissions as a bar of its share of the axis', () => {
    render(<DailyChart days={days} />);
    expect(
      columns().map(
        (column) =>
          column.querySelector<HTMLElement>('.organizer-chart__bar')?.style
            .height ?? null,
      ),
    ).toEqual(['86%', null, '20%']);
  });

  it('names each day with its count for a pointer', () => {
    render(<DailyChart days={days} />);
    expect(columns().map((column) => column.getAttribute('title'))).toEqual([
      '1 Mar 2031: 43 submissions',
      '2 Mar 2031: 0 submissions',
      '3 Mar 2031: 10 submissions',
    ]);
  });

  it('sums the days up for assistive technology', () => {
    render(<DailyChart days={days} />);
    expect(screen.getByRole('img')).toHaveAccessibleName(
      'Submissions per day from 1 Mar 2031 to 3 Mar 2031: 53 in total, the most on 1 Mar 2031 (43).',
    );
  });

  it('labels a single day once', () => {
    render(
      <DailyChart days={[{ day: new Date(2031, 2, 1), submissions: 1 }]} />,
    );
    const dates = document.querySelector('.organizer-chart__dates');
    expect(dates?.children).toHaveLength(1);
    expect(screen.getByRole('img')).toHaveAccessibleName(
      /: 1 in total, the most on 1\sMar\s2031 \(1\)\.$/,
    );
  });
});
