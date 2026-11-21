import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { useState } from 'react';
import { I18nProvider } from 'react-aria-components';
import { describe, expect, it, vi } from 'vitest';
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
});
