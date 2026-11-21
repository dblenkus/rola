import { describe, expect, it } from 'vitest';
import type { Theme } from '../../shared/api/types';
import {
  checkRows,
  newThemeRow,
  rowChanged,
  storedThemeRows,
  themeRequests,
  withItemErrors,
  type ThemeRow,
} from './themeRows';

const nature: Theme = {
  id: 2,
  created: '2026-01-01T00:00:00Z',
  modified: '2026-01-01T00:00:00Z',
  title: 'Nature',
  is_series: false,
  max_photos: 2,
};

const portraits: Theme = { ...nature, id: 3, title: 'Portraits' };

function stored(): ThemeRow[] {
  return storedThemeRows([nature, portraits]);
}

describe('theme rows', () => {
  it('start from the stored themes, unchanged', () => {
    const rows = stored();
    expect(rows.map((row) => [row.key, row.draft])).toEqual([
      ['theme-2', { title: 'Nature', max_photos: 2, is_series: false }],
      ['theme-3', { title: 'Portraits', max_photos: 2, is_series: false }],
    ]);
    expect(rows.some(rowChanged)).toBe(false);
  });

  it('count a new, a removed and a changed theme as changes', () => {
    const [first, second] = stored();
    if (!first || !second) throw new Error('Two rows expected');
    expect(rowChanged(newThemeRow())).toBe(true);
    expect(rowChanged({ ...first, removed: true })).toBe(true);
    expect(
      rowChanged({ ...second, draft: { ...second.draft, max_photos: 3 } }),
    ).toBe(true);
  });

  it('give each new row its own key', () => {
    expect(newThemeRow().key).not.toBe(newThemeRow().key);
  });

  it('send the kept themes, a stored one with its id', () => {
    const [first, second] = stored();
    if (!first || !second) throw new Error('Two rows expected');
    const added = {
      ...newThemeRow(),
      draft: { title: 'Night', max_photos: 5, is_series: true },
    };
    expect(themeRequests([{ ...first, removed: true }, second, added])).toEqual(
      [
        { id: 3, title: 'Portraits', max_photos: 2, is_series: false },
        { title: 'Night', max_photos: 5, is_series: true },
      ],
    );
  });

  it('check only the kept rows', () => {
    const empty = newThemeRow();
    const { rows, valid } = checkRows([{ ...empty, removed: true }]);
    expect(valid).toBe(true);
    expect(rows[0]?.clientErrors).toEqual({});
    const checked = checkRows([empty]);
    expect(checked.valid).toBe(false);
    expect(checked.rows[0]?.clientErrors).toEqual({
      title: 'organizer_error_title_required',
      max_photos: 'organizer_error_photos_required',
    });
  });

  it("put the server's messages in the row that was sent at their index", () => {
    const [first, second] = stored();
    if (!first || !second) throw new Error('Two rows expected');
    const rows = [{ ...first, removed: true }, second];
    const withErrors = withItemErrors(
      rows,
      [second],
      new Map([
        [
          0,
          {
            max_photos: ['Too many.'],
            is_series: ['Fixed.'],
            id: ['Not a theme of this contest.'],
          },
        ],
      ]),
    );
    expect(withErrors[0]?.serverErrors).toEqual({});
    expect(withErrors[1]?.serverErrors).toEqual({
      max_photos: ['Too many.'],
      non_field_errors: ['Fixed.', 'Not a theme of this contest.'],
    });
  });

  it('refuse messages about an item that was not sent', () => {
    expect(() =>
      withItemErrors(stored(), [], new Map([[0, { title: ['Bad.'] }]])),
    ).toThrow('The server refused theme 0, which was not sent');
  });
});
