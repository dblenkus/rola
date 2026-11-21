import { render, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { useEffect, useState } from 'react';
import { MemoryRouter } from 'react-router';
import { describe, expect, it } from 'vitest';
import AriaProviders from '../../../app/AriaProviders';
import type { Theme } from '../../../shared/api/types';
import type { Stage } from '../stage';
import { newThemeRow, storedThemeRows, type ThemeRow } from '../themeRows';
import { themeRules } from '../themeRules';
import ThemeRows from './ThemeRows';

const nature: Theme = {
  id: 2,
  created: '2026-01-01T00:00:00Z',
  modified: '2026-01-01T00:00:00Z',
  title: 'Nature',
  is_series: false,
  max_photos: 2,
};

const portraits: Theme = {
  ...nature,
  id: 3,
  title: 'Portraits',
  is_series: true,
  max_photos: 4,
};

// The rows that the list passed up, as the harness holds them.
let shown: readonly ThemeRow[] = [];

function Harness({
  initial,
  stage,
}: {
  initial: () => ThemeRow[];
  stage: Stage;
}) {
  const [rows, setRows] = useState(initial);
  useEffect(() => {
    shown = rows;
  }, [rows]);
  return (
    <ThemeRows
      rows={rows}
      rules={themeRules(stage)}
      onChange={(update) => setRows(update)}
    />
  );
}

function renderRows(
  stage: Stage,
  initial = () => storedThemeRows([nature, portraits]),
) {
  render(
    <MemoryRouter>
      <AriaProviders>
        <Harness initial={initial} stage={stage} />
      </AriaProviders>
    </MemoryRouter>,
  );
}

const groupNames = () =>
  screen.getAllByRole('group').map((group) => group.getAttribute('aria-label'));

const row = (name: string) => screen.getByRole('group', { name });

describe('theme rows', () => {
  it('shows each theme in a group named by its title', () => {
    renderRows('upcoming');
    expect(groupNames()).toEqual(['Theme Nature', 'Theme Portraits']);
    const second = row('Theme Portraits');
    expect(within(second).getByRole('textbox', { name: 'Title' })).toHaveValue(
      'Portraits',
    );
    expect(
      within(second).getByRole('textbox', { name: 'Most photos per entrant' }),
    ).toHaveValue('4');
    expect(
      within(second).getByRole('checkbox', { name: 'Series' }),
    ).toBeChecked();
    expect(
      within(second).getByRole('button', { name: 'Remove Portraits' }),
    ).toHaveTextContent('Remove');
  });

  it('keeps the stored title as the name while a theme is renamed', async () => {
    renderRows('upcoming');
    const user = userEvent.setup();
    const title = within(row('Theme Nature')).getByRole('textbox', {
      name: 'Title',
    });
    await user.clear(title);
    await user.type(title, 'Wild');
    expect(groupNames()).toEqual(['Theme Nature', 'Theme Portraits']);
    expect(shown.map((each) => each.draft.title)).toEqual([
      'Wild',
      'Portraits',
    ]);
  });

  it('adds an empty row named by its place until it has a title', async () => {
    renderRows('upcoming');
    const user = userEvent.setup();
    await user.click(screen.getByRole('button', { name: 'Add theme' }));
    await user.click(screen.getByRole('button', { name: 'Add theme' }));
    expect(groupNames()).toEqual([
      'Theme Nature',
      'Theme Portraits',
      'New theme 1',
      'New theme 2',
    ]);
    const title = within(row('New theme 2')).getByRole('textbox', {
      name: 'Title',
    });
    expect(title).toHaveFocus();
    await user.type(title, ' Night ');
    expect(groupNames().at(-1)).toBe('Theme Night');
    expect(shown.at(-1)).toMatchObject({
      stored: null,
      removed: false,
      draft: { title: ' Night ', max_photos: null, is_series: false },
    });
  });

  it('drops a new row at once', async () => {
    renderRows('upcoming', () => [newThemeRow(), newThemeRow()]);
    const user = userEvent.setup();
    expect(groupNames()).toEqual(['New theme 1', 'New theme 2']);
    await user.click(
      screen.getByRole('button', { name: 'Remove New theme 1' }),
    );
    // The other new row is now the first.
    expect(groupNames()).toEqual(['New theme 1']);
    expect(shown).toHaveLength(1);
    expect(screen.getByRole('button', { name: 'Add theme' })).toHaveFocus();
  });

  it('marks a stored theme to be deleted, until Undo', async () => {
    renderRows('upcoming');
    const user = userEvent.setup();
    const title = within(row('Theme Nature')).getByRole('textbox', {
      name: 'Title',
    });
    await user.type(title, '!');
    await user.click(screen.getByRole('button', { name: 'Remove Nature' }));

    const removed = row('Theme Nature');
    expect(within(removed).queryByRole('textbox')).not.toBeInTheDocument();
    expect(within(removed).queryByRole('checkbox')).not.toBeInTheDocument();
    expect(within(removed).getByText('Nature').tagName).toBe('DEL');
    expect(
      within(removed).getByText('Deleted when you save.'),
    ).toBeInTheDocument();
    const undo = within(removed).getByRole('button', {
      name: 'Undo removing Nature',
    });
    expect(undo).toHaveTextContent('Undo');
    expect(undo).toHaveFocus();
    expect(shown.map((each) => each.removed)).toEqual([true, false]);

    await user.click(undo);
    expect(shown.map((each) => each.removed)).toEqual([false, false]);
    // The theme comes back as it was before it was removed.
    expect(
      within(row('Theme Nature')).getByRole('textbox', { name: 'Title' }),
    ).toHaveValue('Nature!');
    expect(screen.getByRole('button', { name: 'Remove Nature' })).toHaveFocus();
  });

  it('lets stored themes only take more photos, and not be removed, while entries are open', async () => {
    renderRows('open');
    const user = userEvent.setup();
    expect(
      screen.queryByRole('button', { name: /^Remove/ }),
    ).not.toBeInTheDocument();
    const nature = row('Theme Nature');
    expect(
      within(nature).getByRole('checkbox', { name: 'Series' }),
    ).toBeDisabled();
    const photos = within(nature).getByRole('textbox', {
      name: 'Most photos per entrant',
    });
    expect(photos).toHaveAccessibleDescription(
      'Entries are open, so this can only rise.',
    );
    expect(photos).not.toHaveAttribute('readonly');
    await user.clear(photos);
    await user.type(photos, '1');
    await user.tab();
    expect(photos).toHaveValue('2');

    // A new theme takes any value, may be a series, and can be removed.
    await user.click(screen.getByRole('button', { name: 'Add theme' }));
    const added = row('New theme 1');
    expect(
      within(added).getByRole('checkbox', { name: 'Series' }),
    ).toBeEnabled();
    expect(
      within(added).getByRole('textbox', { name: 'Most photos per entrant' }),
    ).not.toHaveAccessibleDescription();
    expect(
      within(added).getByRole('button', { name: 'Remove New theme 1' }),
    ).toBeInTheDocument();
  });

  it.each(['judging', 'published'] as const)(
    'lets stored themes only be renamed once entries close (%s)',
    (stage) => {
      renderRows(stage);
      expect(
        screen.queryByRole('button', { name: 'Add theme' }),
      ).not.toBeInTheDocument();
      expect(screen.queryByRole('button')).not.toBeInTheDocument();
      const portraitsRow = row('Theme Portraits');
      const photos = within(portraitsRow).getByRole('textbox', {
        name: 'Most photos per entrant',
      });
      expect(photos).toHaveAttribute('readonly');
      expect(photos).toHaveAccessibleDescription(
        'Entries have closed, so this can no longer change.',
      );
      expect(
        within(portraitsRow).getByRole('checkbox', { name: 'Series' }),
      ).toBeDisabled();
      expect(
        within(portraitsRow).getByRole('textbox', { name: 'Title' }),
      ).not.toHaveAttribute('readonly');
    },
  );

  it('keeps the number of photos within 1 and 100', async () => {
    renderRows('upcoming');
    const user = userEvent.setup();
    const photos = within(row('Theme Nature')).getByRole('textbox', {
      name: 'Most photos per entrant',
    });
    await user.clear(photos);
    await user.type(photos, '0');
    await user.tab();
    expect(photos).toHaveValue('1');
    await user.clear(photos);
    await user.type(photos, '250');
    await user.tab();
    expect(photos).toHaveValue('100');
  });
});
