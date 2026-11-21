import axios from 'axios';

import { formErrors } from '../../shared/api/errors';

export type SplitFormErrors<Field extends string> = Partial<
  Record<Field | 'non_field_errors', string[]>
>;

// Sorts the server's errors (as formErrors reads them) by the fields that a
// form shows. The messages of any other key, such as a field the form does
// not have, go to non_field_errors with the server's own, so none is lost.
export function splitFormErrors<Field extends string>(
  errors: Record<string, string[]>,
  fields: readonly Field[],
): SplitFormErrors<Field> {
  const result: SplitFormErrors<Field> = {};
  const other: string[] = [];
  for (const [key, messages] of Object.entries(errors)) {
    const field = fields.find((name) => name === key);
    if (field === undefined) {
      other.push(...messages);
    } else {
      result[field] = messages;
    }
  }
  if (other.length) result.non_field_errors = other;
  return result;
}

// The errors without those of the given fields, such as the fields that
// have changed since they were checked.
export function withoutFields<Errors extends Partial<Record<string, unknown>>>(
  errors: Errors,
  fields: readonly (keyof Errors)[],
): Errors {
  const rest = { ...errors };
  for (const field of fields) delete rest[field];
  return rest;
}

// The server's messages about a list of themes that a contest's write sent:
// each refused item's by its index in the list, and those about the list as
// a whole.
export interface ThemeListErrors {
  items: Map<number, Record<string, string[]>>;
  list: string[];
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function isMessages(value: unknown): value is string[] {
  return (
    Array.isArray(value) &&
    value.every((message): message is string => typeof message === 'string')
  );
}

// An item's messages by field, as formErrors reads a form's.
function itemMessages(value: unknown): Record<string, string[]> {
  const messages: Record<string, string[]> = {};
  if (!isRecord(value)) return messages;
  for (const [field, list] of Object.entries(value)) {
    if (typeof list === 'string') messages[field] = [list];
    else if (isMessages(list)) messages[field] = list;
  }
  return messages;
}

function themeListErrors(value: unknown): ThemeListErrors {
  const errors: ThemeListErrors = { items: new Map(), list: [] };
  if (isMessages(value)) {
    errors.list = value;
  } else if (isRecord(value)) {
    // DRF keys a nested list's item errors by the item's index.
    for (const [index, item] of Object.entries(value)) {
      const messages = itemMessages(item);
      if (/^\d+$/.test(index) && Object.keys(messages).length) {
        errors.items.set(Number(index), messages);
      }
    }
  }
  return errors;
}

// The server's 400 answer to a contest's write that sent themes: the
// themes' messages, and every other message by its key as formErrors reads
// them.
export function contestWriteErrors(error: unknown): {
  fields: Record<string, string[]>;
  themes: ThemeListErrors;
} {
  if (!axios.isAxiosError<unknown>(error)) throw error;
  const data = error.response?.data;
  const themes = themeListErrors(isRecord(data) ? data.themes : undefined);
  const hasThemeErrors = themes.list.length > 0 || themes.items.size > 0;
  const onlyThemes =
    isRecord(data) && Object.keys(data).every((key) => key === 'themes');
  // formErrors reads a list of the themes' messages as a field's, and says
  // the request failed when it finds nothing else, as with only item
  // errors.
  const fields =
    hasThemeErrors && onlyThemes
      ? {}
      : withoutFields(formErrors(error), ['themes']);
  return { fields, themes };
}
