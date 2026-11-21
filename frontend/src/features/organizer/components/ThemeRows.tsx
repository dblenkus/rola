import { useEffect, useRef } from 'react';
import { useTranslation } from 'react-i18next';

import Button from '../../../shared/ui/Button';
import Checkbox from '../../../shared/ui/Checkbox';
import Message from '../../../shared/ui/Message';
import NumberField from '../../../shared/ui/NumberField';
import TextField from '../../../shared/ui/TextField';
import { withoutFields } from '../formErrors';
import { newThemeRow, type ThemeRow } from '../themeRows';
import {
  MAX_PHOTOS,
  minPhotos,
  themeDraftFields,
  type ThemeDraft,
  type ThemeRules,
} from '../themeRules';
import './ThemeRows.css';

// Where focus goes once a row's change has rendered: into a row's title
// or onto its one action, or onto Add theme once a new row is dropped.
type FocusTarget =
  { key: string; to: 'title' | 'action' } | { key: null; to: 'add' };

interface ThemeRowsProps {
  rows: readonly ThemeRow[];
  // What the stage leaves open of the stored themes; a new theme takes any
  // value.
  rules: ThemeRules;
  onChange: (update: (rows: readonly ThemeRow[]) => ThemeRow[]) => void;
}

// A list of themes that is saved as a whole, a row each: its title, its
// number of photographs and whether it is a series. A stored theme's row
// keeps what the stage has fixed from changing. Remove drops a new theme at
// once, and marks a stored one, where the stage lets themes be deleted, to
// be deleted by the save, which Undo takes back. Add theme adds an empty
// row, where the stage lets themes be added. Nothing is saved here.
export default function ThemeRows({ rows, rules, onChange }: ThemeRowsProps) {
  const { t } = useTranslation();
  const rowElements = useRef(new Map<string, HTMLElement>());
  const addElement = useRef<HTMLDivElement>(null);
  // Set by a change, and taken once the change has rendered.
  const focusTarget = useRef<FocusTarget | null>(null);

  useEffect(() => {
    const target = focusTarget.current;
    if (target === null) return;
    focusTarget.current = null;
    const container =
      target.key === null
        ? addElement.current
        : (rowElements.current.get(target.key) ?? null);
    container
      ?.querySelector<HTMLElement>(
        {
          title: 'input',
          action: '.organizer-row__action button',
          add: 'button',
        }[target.to],
      )
      ?.focus();
  });

  const update = (key: string, change: (row: ThemeRow) => ThemeRow | null) =>
    onChange((current) =>
      current.flatMap((row) => {
        if (row.key !== key) return [row];
        const changed = change(row);
        return changed === null ? [] : [changed];
      }),
    );

  const changeDraft = (key: string, changes: Partial<ThemeDraft>): void => {
    const changed = themeDraftFields.filter((field) => field in changes);
    update(key, (row) => ({
      ...row,
      draft: { ...row.draft, ...changes },
      // A field's error goes once the field changes, and the server's
      // messages about the whole theme with any change to it.
      clientErrors: withoutFields(row.clientErrors, changed),
      serverErrors: withoutFields(row.serverErrors, [
        ...changed,
        'non_field_errors',
      ]),
    }));
  };

  const setFocus = (target: FocusTarget): void => {
    focusTarget.current = target;
  };

  const add = (): void => {
    const row = newThemeRow();
    onChange((current) => [...current, row]);
    setFocus({ key: row.key, to: 'title' });
  };

  const remove = (row: ThemeRow): void => {
    if (row.stored === null) {
      update(row.key, () => null);
      setFocus({ key: null, to: 'add' });
    } else {
      update(row.key, (each) => ({
        ...each,
        removed: true,
        clientErrors: {},
        serverErrors: {},
      }));
      setFocus({ key: row.key, to: 'action' });
    }
  };

  const restore = (row: ThemeRow): void => {
    update(row.key, (each) => ({ ...each, removed: false }));
    setFocus({ key: row.key, to: 'action' });
  };

  // A stored theme goes by its stored title, so that its name stays while
  // it is renamed; a new one by what is typed, until then by its place
  // among the new ones.
  const named: { row: ThemeRow; name: string }[] = [];
  let newCount = 0;
  for (const row of rows) {
    if (row.stored === null) newCount += 1;
    named.push({
      row,
      name:
        row.stored?.title ??
        (row.draft.title.trim() || t('organizer_new_theme_n', { n: newCount })),
    });
  }

  return (
    <div className="organizer-rows">
      <ul className="organizer-rows__list">
        {named.map(({ row, name }) => {
          const label =
            row.stored !== null || row.draft.title.trim()
              ? t('organizer_theme_form', { theme: name })
              : name;
          return (
            <li
              key={row.key}
              className="organizer-rows__item"
              ref={(element) => {
                if (element === null) rowElements.current.delete(row.key);
                else rowElements.current.set(row.key, element);
              }}
            >
              <div
                role="group"
                aria-label={label}
                className={
                  row.removed
                    ? 'organizer-row organizer-row--removed'
                    : 'organizer-row'
                }
              >
                {row.removed ? (
                  <div className="organizer-row__removed">
                    <del className="organizer-row__removed-title body">
                      {name}
                    </del>
                    <p className="organizer-row__removed-note small">
                      {t('organizer_theme_removed')}
                    </p>
                  </div>
                ) : (
                  <RowFields
                    row={row}
                    rules={rules}
                    onChange={(changes) => changeDraft(row.key, changes)}
                  />
                )}
                <div className="organizer-row__action">
                  {row.removed ? (
                    <Button
                      variant="quiet"
                      aria-label={t('organizer_undo_remove_theme', {
                        theme: name,
                      })}
                      onPress={() => restore(row)}
                    >
                      {t('organizer_undo')}
                    </Button>
                  ) : (
                    (row.stored === null || rules.canDelete) && (
                      <Button
                        variant="quiet"
                        aria-label={t('organizer_remove_theme', {
                          theme: name,
                        })}
                        onPress={() => remove(row)}
                      >
                        {t('organizer_remove')}
                      </Button>
                    )
                  )}
                </div>
              </div>
            </li>
          );
        })}
      </ul>
      {rules.canAdd && (
        <div className="organizer-rows__add" ref={addElement}>
          <Button icon="plus" onPress={add}>
            {t('organizer_add_theme')}
          </Button>
        </div>
      )}
    </div>
  );
}

function RowFields({
  row,
  rules,
  onChange,
}: {
  row: ThemeRow;
  rules: ThemeRules;
  onChange: (changes: Partial<ThemeDraft>) => void;
}) {
  const { t } = useTranslation();
  const { stored, draft, clientErrors, serverErrors } = row;
  // A new theme takes any value; a stored one what the stage leaves open.
  const seriesEditable = stored === null || rules.seriesEditable;
  const photosFixed = stored !== null && rules.photos === 'fixed';
  const photosMin = stored === null ? 1 : minPhotos(rules, stored.max_photos);
  const photosNote =
    stored === null || rules.photos === 'free'
      ? undefined
      : rules.photos === 'rise'
        ? t('organizer_theme_photos_rise')
        : t('organizer_theme_photos_fixed');

  const fieldError = (field: 'title' | 'max_photos'): string | null => {
    const key = clientErrors[field];
    if (key !== undefined) return t(key);
    return serverErrors[field]?.join(' ') ?? null;
  };
  // The checkbox has no place for an error of its own; the row's message
  // shows it with the server's other messages about the theme.
  const rowErrors = [
    ...(serverErrors.is_series ?? []),
    ...(serverErrors.non_field_errors ?? []),
  ];

  return (
    <div className="organizer-row__body">
      <div className="organizer-row__fields">
        <div className="organizer-row__title">
          <TextField
            name="title"
            label={t('organizer_title')}
            value={draft.title}
            error={fieldError('title')}
            required
            onChange={({ value }) => onChange({ title: value })}
          />
        </div>
        <div className="organizer-row__photos">
          <NumberField
            name="max_photos"
            label={t('organizer_theme_max_photos')}
            value={draft.max_photos}
            error={fieldError('max_photos')}
            minValue={photosMin}
            maxValue={MAX_PHOTOS}
            required
            readOnly={photosFixed}
            {...(photosNote === undefined ? {} : { description: photosNote })}
            onChange={({ value }) => onChange({ max_photos: value })}
          />
        </div>
        <div className="organizer-row__series">
          <Checkbox
            label={t('organizer_theme_series')}
            isSelected={draft.is_series}
            isDisabled={!seriesEditable}
            onChange={(selected) => onChange({ is_series: selected })}
          />
        </div>
      </div>
      {rowErrors.length > 0 && (
        <div className="organizer-row__message">
          <Message severity="error">{rowErrors.join(' ')}</Message>
        </div>
      )}
    </div>
  );
}
