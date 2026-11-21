import type { ContestTheme, Theme } from '../../shared/api/types';
import type { Stage } from './stage';

// The most photographs a theme can take, the Theme model's MaxValueValidator
// (rola/contests/models.py).
export const MAX_PHOTOS = 100;

// A theme as its row holds it: the number is null while the field is empty.
export interface ThemeDraft {
  title: string;
  max_photos: number | null;
  is_series: boolean;
}

export type ThemeDraftField = keyof ThemeDraft;

export const themeDraftFields: readonly ThemeDraftField[] = [
  'title',
  'max_photos',
  'is_series',
];

// The translation key of each field's problem.
export type ThemeDraftErrors = Partial<Record<ThemeDraftField, string>>;

// What the stage leaves open of a contest's themes.
export interface ThemeRules {
  // Themes can be added.
  canAdd: boolean;
  // Themes can be deleted.
  canDelete: boolean;
  // Whether a stored theme is a series can change.
  seriesEditable: boolean;
  // How a stored theme's number of photographs can change: freely, only
  // upwards, or not at all.
  photos: 'free' | 'rise' | 'fixed';
}

// The rules of the server's create_theme, update_theme and delete_theme
// (rola/contests/services.py): before the start everything changes and
// themes can be deleted; while entries are open themes can be added and
// renamed and their number of photographs can rise; once entries close
// themes can only be renamed. So no entry made can break its theme's rules.
const rulesByStage: Record<Stage, ThemeRules> = {
  upcoming: {
    canAdd: true,
    canDelete: true,
    seriesEditable: true,
    photos: 'free',
  },
  open: {
    canAdd: true,
    canDelete: false,
    seriesEditable: false,
    photos: 'rise',
  },
  judging: {
    canAdd: false,
    canDelete: false,
    seriesEditable: false,
    photos: 'fixed',
  },
  published: {
    canAdd: false,
    canDelete: false,
    seriesEditable: false,
    photos: 'fixed',
  },
};

export function themeRules(stage: Stage): ThemeRules {
  return rulesByStage[stage];
}

// The least number of photographs that a theme may get in the stage: one,
// or, while entries are open, the stored number, which may only rise.
export function minPhotos(rules: ThemeRules, stored: number): number {
  return rules.photos === 'free' ? 1 : stored;
}

// Whether the theme is a series; the API always sends it, and its schema
// marks it optional only because the model gives it a default.
function storedSeries(theme: Pick<Theme, 'id' | 'is_series'>): boolean {
  if (theme.is_series === undefined) {
    throw new Error(`The theme ${theme.id} came without is_series`);
  }
  return theme.is_series;
}

export function themeDraft(theme: Theme): ThemeDraft {
  return {
    title: theme.title,
    max_photos: theme.max_photos,
    is_series: storedSeries(theme),
  };
}

export const emptyThemeDraft: ThemeDraft = {
  title: '',
  max_photos: null,
  is_series: false,
};

// The fields whose values in the draft differ from the stored ones, in the
// order of themeDraftFields.
export function changedThemeFields(
  stored: ThemeDraft,
  draft: ThemeDraft,
): ThemeDraftField[] {
  return themeDraftFields.filter((field) => stored[field] !== draft[field]);
}

function copyField<Field extends ThemeDraftField>(
  to: ThemeDraft,
  from: ThemeDraft,
  field: Field,
): void {
  to[field] = from[field];
}

// The draft once a save answers with the stored theme: the stored values,
// except in the fields that the organizer changed after the save sent
// `sent`, which keep the `current` draft's values to be saved next.
export function keepLaterThemeChanges(
  stored: ThemeDraft,
  sent: ThemeDraft,
  current: ThemeDraft,
): ThemeDraft {
  const draft = { ...stored };
  for (const field of changedThemeFields(sent, current)) {
    copyField(draft, current, field);
  }
  return draft;
}

// Checks a theme before it is sent: a title and a number of photographs.
// The number field keeps the number within its bounds, so only an empty one
// is refused here. Returns no entries for a theme the server accepts by
// these rules.
export function validateThemeDraft(draft: ThemeDraft): ThemeDraftErrors {
  const errors: ThemeDraftErrors = {};
  if (!draft.title.trim()) {
    errors.title = 'organizer_error_title_required';
  }
  if (draft.max_photos === null) {
    errors.max_photos = 'organizer_error_photos_required';
  }
  return errors;
}

// The theme as a contest lists it, from the theme endpoints' answer.
export function contestTheme(theme: ContestTheme): Theme {
  return {
    id: theme.id,
    created: theme.created,
    modified: theme.modified,
    title: theme.title,
    is_series: storedSeries(theme),
    max_photos: theme.max_photos,
  };
}
