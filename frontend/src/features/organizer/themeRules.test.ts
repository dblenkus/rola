import { describe, expect, it } from 'vitest';
import type { Theme } from '../../shared/api/types';
import {
  changedThemeFields,
  contestTheme,
  emptyThemeDraft,
  keepLaterThemeChanges,
  minPhotos,
  themeDraft,
  themeRules,
  validateThemeDraft,
} from './themeRules';

const theme: Theme = {
  id: 2,
  created: '2026-01-01T00:00:00Z',
  modified: '2026-01-01T00:00:00Z',
  title: 'Nature',
  is_series: false,
  max_photos: 4,
};

describe('themeRules', () => {
  it('leaves everything open before the start', () => {
    expect(themeRules('upcoming')).toEqual({
      canAdd: true,
      canDelete: true,
      seriesEditable: true,
      photos: 'free',
    });
  });

  it('lets themes be added and their photos rise while entries are open', () => {
    expect(themeRules('open')).toEqual({
      canAdd: true,
      canDelete: false,
      seriesEditable: false,
      photos: 'rise',
    });
  });

  it.each(['judging', 'published'] as const)(
    'lets themes only be renamed once entries close (%s)',
    (stage) => {
      expect(themeRules(stage)).toEqual({
        canAdd: false,
        canDelete: false,
        seriesEditable: false,
        photos: 'fixed',
      });
    },
  );
});

describe('minPhotos', () => {
  it('is one before the start, and the stored number after it', () => {
    expect(minPhotos(themeRules('upcoming'), 4)).toBe(1);
    expect(minPhotos(themeRules('open'), 4)).toBe(4);
    expect(minPhotos(themeRules('judging'), 4)).toBe(4);
  });
});

describe('validateThemeDraft', () => {
  it('asks for a title and a number of photos', () => {
    expect(validateThemeDraft(emptyThemeDraft)).toEqual({
      title: 'organizer_error_title_required',
      max_photos: 'organizer_error_photos_required',
    });
    expect(
      validateThemeDraft({ title: '  ', max_photos: 1, is_series: false }),
    ).toEqual({ title: 'organizer_error_title_required' });
  });

  it('accepts a theme with both', () => {
    expect(
      validateThemeDraft({ title: 'Nature', max_photos: 1, is_series: true }),
    ).toEqual({});
  });
});

describe('theme drafts', () => {
  it('holds the stored values', () => {
    expect(themeDraft(theme)).toEqual({
      title: 'Nature',
      max_photos: 4,
      is_series: false,
    });
  });

  it('refuses a theme without is_series', () => {
    const partial: Theme = { ...theme };
    delete partial.is_series;
    expect(() => themeDraft(partial)).toThrow('without is_series');
  });

  it('names the changed fields in order', () => {
    expect(
      changedThemeFields(themeDraft(theme), {
        title: 'Nature',
        max_photos: 5,
        is_series: true,
      }),
    ).toEqual(['max_photos', 'is_series']);
  });

  it('keeps what changed after a save was sent, and takes the rest as stored', () => {
    const sent = { title: 'Wild ', max_photos: 4, is_series: false };
    const current = { title: 'Wild ', max_photos: 6, is_series: false };
    const stored = { title: 'Wild', max_photos: 4, is_series: false };
    expect(keepLaterThemeChanges(stored, sent, current)).toEqual({
      title: 'Wild',
      max_photos: 6,
      is_series: false,
    });
  });
});

describe('contestTheme', () => {
  it('drops the contest from the theme endpoints answer', () => {
    expect(contestTheme({ ...theme, is_series: true, contest: 4 })).toEqual({
      ...theme,
      is_series: true,
    });
  });
});
