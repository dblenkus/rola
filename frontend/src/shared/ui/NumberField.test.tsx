import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { useState } from 'react';
import { I18nProvider } from 'react-aria-components';
import { describe, expect, it, vi } from 'vitest';
import NumberField, { type NumberChange } from './NumberField';

// A field whose form stores what it reports.
function renderStored({
  initial = 5,
  readOnly = false,
  fractionDigits = 0,
}: {
  initial?: number | null;
  readOnly?: boolean;
  fractionDigits?: 0 | 1;
} = {}) {
  const onChange = vi.fn<(change: NumberChange) => void>();
  function StoredField() {
    const [value, setValue] = useState<number | null>(initial);
    return (
      <I18nProvider locale="sl-SI">
        <NumberField
          name="max_photos"
          label="Photographs"
          value={value}
          error={null}
          minValue={1}
          maxValue={100}
          readOnly={readOnly}
          fractionDigits={fractionDigits}
          onChange={(change) => {
            onChange(change);
            setValue(change.value);
          }}
        />
      </I18nProvider>
    );
  }
  render(<StoredField />);
  return {
    onChange,
    input: screen.getByRole('textbox', { name: 'Photographs' }),
  };
}

describe('number field', () => {
  it('shows the value in a labelled input', () => {
    const { input } = renderStored({ initial: 12 });
    expect(input).toHaveClass('rl-field__input');
    expect(input).toHaveValue('12');
  });

  it('reports a typed number when the field is left', async () => {
    const { onChange, input } = renderStored();
    const user = userEvent.setup();
    await user.clear(input);
    await user.type(input, '12');
    expect(onChange).not.toHaveBeenCalled();
    await user.tab();
    expect(onChange).toHaveBeenCalledTimes(1);
    expect(onChange).toHaveBeenCalledWith({ name: 'max_photos', value: 12 });
  });

  it('reports a typed number on Enter', async () => {
    const { onChange, input } = renderStored();
    const user = userEvent.setup();
    await user.clear(input);
    await user.type(input, '7{Enter}');
    expect(onChange).toHaveBeenLastCalledWith({ name: 'max_photos', value: 7 });
  });

  it('steps by one with the arrow keys', async () => {
    const { onChange, input } = renderStored();
    const user = userEvent.setup();
    await user.click(input);
    await user.keyboard('{ArrowUp}');
    expect(onChange).toHaveBeenLastCalledWith({ name: 'max_photos', value: 6 });
    await user.keyboard('{ArrowDown}{ArrowDown}');
    expect(onChange).toHaveBeenLastCalledWith({ name: 'max_photos', value: 4 });
  });

  it('accepts whole numbers only', async () => {
    const { input } = renderStored();
    const user = userEvent.setup();
    await user.clear(input);
    await user.type(input, '2,5');
    expect(input).toHaveValue('25');
  });

  it("takes one decimal in the language's format where it allows one", async () => {
    const { onChange, input } = renderStored({ fractionDigits: 1 });
    const user = userEvent.setup();
    await user.clear(input);
    await user.type(input, '2,5');
    expect(input).toHaveValue('2,5');
    await user.tab();
    expect(onChange).toHaveBeenLastCalledWith({
      name: 'max_photos',
      value: 2.5,
    });
  });

  it('rounds a typed number to one decimal where it allows one', async () => {
    const { onChange, input } = renderStored({ fractionDigits: 1 });
    const user = userEvent.setup();
    await user.clear(input);
    await user.type(input, '2,46');
    await user.tab();
    expect(onChange).toHaveBeenLastCalledWith({
      name: 'max_photos',
      value: 2.5,
    });
    expect(input).toHaveValue('2,5');
  });

  it('steps by a tenth where it allows a decimal', async () => {
    const { onChange, input } = renderStored({ fractionDigits: 1 });
    const user = userEvent.setup();
    await user.click(input);
    await user.keyboard('{ArrowUp}');
    expect(onChange).toHaveBeenLastCalledWith({
      name: 'max_photos',
      value: 5.1,
    });
  });

  it('clamps a typed number to the bounds', async () => {
    const { onChange, input } = renderStored();
    const user = userEvent.setup();
    await user.clear(input);
    await user.type(input, '250');
    await user.tab();
    expect(onChange).toHaveBeenLastCalledWith({
      name: 'max_photos',
      value: 100,
    });
    expect(input).toHaveValue('100');

    await user.clear(input);
    await user.type(input, '0');
    await user.tab();
    expect(onChange).toHaveBeenLastCalledWith({ name: 'max_photos', value: 1 });
  });

  it('reports no number once the field is emptied', async () => {
    const { onChange, input } = renderStored();
    const user = userEvent.setup();
    await user.clear(input);
    await user.tab();
    expect(onChange).toHaveBeenLastCalledWith({
      name: 'max_photos',
      value: null,
    });
    expect(input).toHaveValue('');
  });

  it('shows an empty field for no number', () => {
    const { input } = renderStored({ initial: null });
    expect(input).toHaveValue('');
  });

  it('does not change a read-only value', async () => {
    const { onChange, input } = renderStored({ readOnly: true });
    const user = userEvent.setup();
    expect(input).toHaveAttribute('readonly');
    await user.click(input);
    await user.keyboard('{ArrowUp}9');
    await user.tab();
    expect(onChange).not.toHaveBeenCalled();
    expect(input).toHaveValue('5');
  });

  it('describes the field and its error', () => {
    render(
      <NumberField
        name="max_photos"
        label="Photographs"
        value={5}
        error="Entries are open, so the number can only rise."
        description="Between 1 and 100."
        required
        onChange={vi.fn()}
      />,
    );
    const input = screen.getByRole('textbox', { name: 'Photographs' });
    expect(input).toHaveAccessibleDescription(
      'Between 1 and 100. Entries are open, so the number can only rise.',
    );
    expect(input).toHaveAttribute('aria-invalid', 'true');
    expect(input).toHaveAttribute('aria-required', 'true');
    expect(input.closest('.rl-field')).toHaveClass('rl-field--invalid');
    expect(
      screen.getByText('Entries are open, so the number can only rise.'),
    ).toHaveClass('rl-field__error');
  });

  it('is valid without an error', () => {
    const { input } = renderStored();
    expect(input).not.toHaveAttribute('aria-invalid');
  });
});
