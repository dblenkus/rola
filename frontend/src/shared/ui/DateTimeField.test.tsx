import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { useState } from 'react';
import { I18nProvider } from 'react-aria-components';
import { afterEach, describe, expect, it, vi } from 'vitest';
import DateTimeField, { type DateTimeChange } from './DateTimeField';

// The tests run in whatever time zone the machine has, so every expectation
// is built from local calendar fields, as the field shows them.

// A field whose form stores what it reports.
function renderStored({
  initial = null,
  readOnly = false,
  locale = 'sl-SI',
}: {
  initial?: Date | null;
  readOnly?: boolean;
  locale?: string;
} = {}) {
  const onChange = vi.fn<(change: DateTimeChange) => void>();
  function StoredField() {
    const [value, setValue] = useState<Date | null>(initial);
    return (
      <I18nProvider locale={locale}>
        <DateTimeField
          name="start_date"
          label="Entries open"
          value={value}
          error={null}
          readOnly={readOnly}
          onChange={(change) => {
            onChange(change);
            setValue(change.value);
          }}
        />
      </I18nProvider>
    );
  }
  render(<StoredField />);
  return { onChange };
}

function segments(): HTMLElement[] {
  return screen.getAllByRole('spinbutton');
}

function segmentTypes(): (string | null)[] {
  return segments().map((segment) => segment.getAttribute('data-type'));
}

function segmentTexts(): (string | null)[] {
  return segments().map((segment) => segment.textContent);
}

function calendarButton(): HTMLElement {
  return screen.getByRole('button', { name: 'Choose a date Entries open' });
}

// The day of the shown month that the calendar names in Slovenian, such as
// "20. marec 2031".
function day(name: string): HTMLElement {
  return within(screen.getByRole('grid')).getByRole('button', {
    name: new RegExp(`, ${name}`),
  });
}

function weekdays(): (string | null)[] {
  return within(screen.getByRole('grid', { hidden: true }))
    .getAllByRole('columnheader', { hidden: true })
    .map((header) => header.textContent);
}

function segment(type: string): HTMLElement {
  const found = segments().find(
    (element) => element.getAttribute('data-type') === type,
  );
  if (!found) throw new Error(`The field has no ${type} segment`);
  return found;
}

describe('date-time field', () => {
  it('is a group of segments to the minute, without the time zone', () => {
    renderStored();
    expect(screen.getByRole('group', { name: 'Entries open' })).toHaveClass(
      'rl-field__input',
    );
    expect(segmentTypes()).toEqual(['day', 'month', 'year', 'hour', 'minute']);
  });

  it('orders the segments and the hours by another language', () => {
    renderStored({ locale: 'en-US' });
    expect(segmentTypes()).toEqual([
      'month',
      'day',
      'year',
      'hour',
      'minute',
      'dayPeriod',
    ]);
  });

  it('shows a moment in the local time zone', () => {
    // 4 March 2031, 09:05 local time, given as the API's UTC string.
    const moment = new Date(2031, 2, 4, 9, 5).toISOString();
    renderStored({ initial: new Date(moment) });
    expect(segmentTexts()).toEqual(['4', '3', '2031', '9', '05']);
  });

  it('reports a typed moment once it is complete', async () => {
    const { onChange } = renderStored();
    const user = userEvent.setup();
    await user.click(segment('day'));
    await user.keyboard('04032031');
    await user.keyboard('14');
    expect(onChange).not.toHaveBeenCalled();
    await user.keyboard('30');
    expect(onChange).toHaveBeenLastCalledWith({
      name: 'start_date',
      value: new Date(2031, 2, 4, 14, 30),
    });
    const reported = onChange.mock.lastCall?.[0].value;
    expect(reported?.toISOString()).toBe(
      new Date(2031, 2, 4, 14, 30).toISOString(),
    );
    // The form's stored value does not reset the segments.
    expect(segmentTexts()).toEqual(['4', '3', '2031', '14', '30']);
  });

  it('keeps the seconds of a given moment when the date changes', async () => {
    const given = new Date(2031, 2, 4, 9, 5, 42);
    const { onChange } = renderStored({ initial: given });
    const user = userEvent.setup();
    await user.click(segment('day'));
    await user.keyboard('{ArrowUp}');
    expect(onChange).toHaveBeenLastCalledWith({
      name: 'start_date',
      value: new Date(2031, 2, 5, 9, 5, 42),
    });
  });

  it('reports no moment while the year is incomplete', async () => {
    const { onChange } = renderStored({ initial: new Date(2031, 2, 4, 9, 5) });
    const user = userEvent.setup();
    await user.click(segment('year'));
    await user.keyboard('203');
    expect(onChange).toHaveBeenLastCalledWith({
      name: 'start_date',
      value: null,
    });
    // The segments keep what was typed.
    expect(segment('year')).toHaveTextContent('203');
    await user.keyboard('2');
    expect(onChange).toHaveBeenLastCalledWith({
      name: 'start_date',
      value: new Date(2032, 2, 4, 9, 5),
    });
  });

  it('reports no moment once the segments are cleared', async () => {
    const { onChange } = renderStored({ initial: new Date(2031, 2, 4, 9, 5) });
    const user = userEvent.setup();
    // Backspace takes one digit of a segment's number.
    for (const [type, digits] of [
      ['minute', 1],
      ['hour', 1],
      ['year', 4],
      ['month', 1],
      ['day', 1],
    ] as const) {
      await user.click(segment(type));
      await user.keyboard('{Backspace}'.repeat(digits));
    }
    expect(onChange).toHaveBeenLastCalledWith({
      name: 'start_date',
      value: null,
    });
    expect(segmentTexts()).not.toContain('2031');
  });

  it('does not change a read-only moment', async () => {
    const { onChange } = renderStored({
      initial: new Date(2031, 2, 4, 9, 5),
      readOnly: true,
    });
    const user = userEvent.setup();
    for (const element of segments()) {
      expect(element).toHaveAttribute('aria-readonly', 'true');
    }
    await user.click(segment('day'));
    await user.keyboard('{ArrowUp}7{Backspace}');
    expect(onChange).not.toHaveBeenCalled();
    expect(segmentTexts()).toEqual(['4', '3', '2031', '9', '05']);
  });

  it('describes the field and its error', () => {
    render(
      <I18nProvider locale="sl-SI">
        <DateTimeField
          name="start_date"
          label="Entries open"
          value={null}
          error="Entries must open before they close."
          description="Times are in your time zone."
          required
          onChange={vi.fn()}
        />
      </I18nProvider>,
    );
    const group = screen.getByRole('group', { name: 'Entries open' });
    expect(group).toHaveAccessibleDescription(
      'Times are in your time zone. Entries must open before they close.',
    );
    expect(group.closest('.rl-field')).toHaveClass('rl-field--invalid');
    for (const element of segments()) {
      expect(element).toHaveAttribute('aria-invalid', 'true');
      expect(element).toHaveAttribute('aria-required', 'true');
    }
    expect(
      screen.getByText('Entries must open before they close.'),
    ).toHaveClass('rl-field__error');
  });

  it('is valid without an error', () => {
    renderStored();
    for (const element of segments()) {
      expect(element).not.toHaveAttribute('aria-invalid');
    }
  });

  describe('calendar', () => {
    afterEach(() => {
      vi.useRealTimers();
    });

    it('opens a calendar of the shown month in the language', async () => {
      renderStored({ initial: new Date(2031, 2, 4, 9, 5) });
      const user = userEvent.setup();
      await user.click(calendarButton());
      const dialog = screen.getByRole('dialog', { name: /Entries open/ });
      expect(within(dialog).getByRole('grid')).toHaveAccessibleName(
        'marec 2031',
      );
      // A Slovenian week starts on Monday.
      expect(weekdays()).toEqual([
        'pon.',
        'tor.',
        'sre.',
        'čet.',
        'pet.',
        'sob.',
        'ned.',
      ]);
      expect(day('4. marec 2031')).toHaveAttribute('data-selected', 'true');
      expect(day('4. marec 2031')).toHaveFocus();
      // The days of February before the 1st are shown, but not chosen.
      expect(day('28. februar 2031')).toHaveAttribute('aria-disabled', 'true');
      expect(
        within(dialog).getByRole('button', { name: 'Next month' }),
      ).toBeInTheDocument();
      await user.click(
        within(dialog).getByRole('button', { name: 'Previous month' }),
      );
      expect(screen.getByRole('grid')).toHaveAccessibleName('februar 2031');
    });

    it('starts the week on Sunday in American English', async () => {
      renderStored({ locale: 'en-US' });
      await userEvent.setup().click(calendarButton());
      expect(weekdays()[0]).toBe('Sun');
    });

    it('keeps the time and seconds when a day is chosen', async () => {
      const { onChange } = renderStored({
        initial: new Date(2031, 2, 4, 9, 5, 42),
      });
      const user = userEvent.setup();
      await user.click(calendarButton());
      await user.click(day('20. marec 2031'));
      expect(onChange).toHaveBeenLastCalledWith({
        name: 'start_date',
        value: new Date(2031, 2, 20, 9, 5, 42),
      });
      expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
      expect(segmentTexts()).toEqual(['20', '3', '2031', '9', '05']);
      // React Aria returns the focus once the popover has gone, which may
      // take a frame.
      await waitFor(() => expect(calendarButton()).toHaveFocus());
    });

    it('opens on today and gives a chosen day midnight without a time', async () => {
      vi.useFakeTimers({ toFake: ['Date'] });
      vi.setSystemTime(new Date(2031, 2, 10, 15, 30));
      const { onChange } = renderStored();
      const user = userEvent.setup();
      await user.click(calendarButton());
      expect(day('10. marec 2031')).toHaveAttribute('data-today', 'true');
      await user.click(day('12. marec 2031'));
      expect(onChange).toHaveBeenLastCalledWith({
        name: 'start_date',
        value: new Date(2031, 2, 12, 0, 0),
      });
      expect(segmentTexts()).toEqual(['12', '3', '2031', '0', '00']);
    });

    it('is chosen from with the keyboard and closes on Escape', async () => {
      const { onChange } = renderStored({
        initial: new Date(2031, 2, 4, 9, 5),
      });
      const user = userEvent.setup();
      calendarButton().focus();
      await user.keyboard('{Enter}');
      expect(day('4. marec 2031')).toHaveFocus();
      await user.keyboard('{Escape}');
      expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
      await waitFor(() => expect(calendarButton()).toHaveFocus());
      expect(onChange).not.toHaveBeenCalled();

      await user.keyboard('{Enter}');
      await user.keyboard('{ArrowDown}{Enter}');
      expect(onChange).toHaveBeenLastCalledWith({
        name: 'start_date',
        value: new Date(2031, 2, 11, 9, 5),
      });
      await waitFor(() => expect(calendarButton()).toHaveFocus());
    });

    it('does not open for a read-only moment', async () => {
      renderStored({
        initial: new Date(2031, 2, 4, 9, 5),
        readOnly: true,
      });
      const user = userEvent.setup();
      expect(calendarButton()).toBeDisabled();
      await user.click(calendarButton());
      expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
    });
  });
});
