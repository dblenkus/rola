import type { Theme, ThemeRequest } from '../../shared/api/types';
import type { SplitFormErrors } from './formErrors';
import {
  changedThemeFields,
  emptyThemeDraft,
  themeDraft,
  validateThemeDraft,
  type ThemeDraft,
  type ThemeDraftErrors,
  type ThemeDraftField,
} from './themeRules';

// One theme of a list that is saved as a whole: a stored theme, or a new
// one that the save adds.
export interface ThemeRow {
  // Tells the rows apart for React, also before a new theme has an id.
  key: string;
  // The stored theme that the row started from, or null for a new one.
  stored: Theme | null;
  // A stored theme that the save deletes. A new theme is dropped instead.
  removed: boolean;
  draft: ThemeDraft;
  // Translation keys from the row's own check.
  clientErrors: ThemeDraftErrors;
  // The server's messages, in its language: at their field, and under
  // non_field_errors those of no field the row shows.
  serverErrors: SplitFormErrors<ThemeDraftField>;
}

let newRows = 0;

// A row for a new theme, empty.
export function newThemeRow(): ThemeRow {
  newRows += 1;
  return {
    key: `new-${newRows}`,
    stored: null,
    removed: false,
    draft: emptyThemeDraft,
    clientErrors: {},
    serverErrors: {},
  };
}

// A row for each stored theme, in the contest's order.
export function storedThemeRows(themes: readonly Theme[]): ThemeRow[] {
  return themes.map((theme) => ({
    key: `theme-${theme.id}`,
    stored: theme,
    removed: false,
    draft: themeDraft(theme),
    clientErrors: {},
    serverErrors: {},
  }));
}

// The rows that the save keeps, in order: every row but the removed ones.
export function keptRows(rows: readonly ThemeRow[]): ThemeRow[] {
  return rows.filter((row) => !row.removed);
}

// Whether the row is a change to the stored list: a new theme, a removed
// one, or a stored one with a changed value.
export function rowChanged(row: ThemeRow): boolean {
  return (
    row.stored === null ||
    row.removed ||
    changedThemeFields(themeDraft(row.stored), row.draft).length > 0
  );
}

// The rows with their own check done on every kept row, and whether every
// kept row passed it. The server's messages go: they were about what the
// rows held when they were sent.
export function checkRows(rows: readonly ThemeRow[]): {
  rows: ThemeRow[];
  valid: boolean;
} {
  let valid = true;
  const checked = rows.map((row) => {
    const clientErrors = row.removed ? {} : validateThemeDraft(row.draft);
    if (Object.keys(clientErrors).length) valid = false;
    return { ...row, clientErrors, serverErrors: {} };
  });
  return { rows: checked, valid };
}

function photosOf(draft: ThemeDraft): number {
  if (draft.max_photos === null) {
    throw new Error('A checked theme draft has a number of photographs');
  }
  return draft.max_photos;
}

// The kept rows as the API takes a contest's whole list of themes: a stored
// theme with its id and every value, a new one without an id.
export function themeRequests(rows: readonly ThemeRow[]): ThemeRequest[] {
  return keptRows(rows).map((row) => ({
    ...(row.stored === null ? {} : { id: row.stored.id }),
    title: row.draft.title,
    max_photos: photosOf(row.draft),
    is_series: row.draft.is_series,
  }));
}

const shownFields: readonly ThemeDraftField[] = ['title', 'max_photos'];

// The server's messages about one theme, sorted by the fields that its row
// shows. Whether the theme is a series has no place for an error of its
// own, so its messages go with those of no field.
function rowErrors(
  messages: Record<string, string[]>,
): SplitFormErrors<ThemeDraftField> {
  const errors: SplitFormErrors<ThemeDraftField> = {};
  const other: string[] = [];
  for (const [key, list] of Object.entries(messages)) {
    const field = shownFields.find((name) => name === key);
    if (field === undefined) other.push(...list);
    else errors[field] = list;
  }
  if (other.length) errors.non_field_errors = other;
  return errors;
}

// The rows with the server's messages about the sent items, by each item's
// index in the sent list, which held the kept rows in order.
export function withItemErrors(
  rows: readonly ThemeRow[],
  sent: readonly ThemeRow[],
  items: ReadonlyMap<number, Record<string, string[]>>,
): ThemeRow[] {
  const byKey = new Map<string, Record<string, string[]>>();
  for (const [index, messages] of items) {
    const row = sent[index];
    if (row === undefined) {
      throw new Error(`The server refused theme ${index}, which was not sent`);
    }
    byKey.set(row.key, messages);
  }
  return rows.map((row) => {
    const messages = byKey.get(row.key);
    return messages === undefined
      ? row
      : { ...row, serverErrors: rowErrors(messages) };
  });
}

// Whether the row has a problem to show.
export function rowInvalid(row: ThemeRow): boolean {
  return (
    Object.keys(row.clientErrors).length > 0 ||
    Object.keys(row.serverErrors).length > 0
  );
}
