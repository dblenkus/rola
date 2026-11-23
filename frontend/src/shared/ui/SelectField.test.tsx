import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { useState } from 'react';
import { describe, expect, it, vi } from 'vitest';
import SelectField, { type SelectOption } from './SelectField';

const options: SelectOption[] = [
  { id: 'any', label: 'All' },
  { id: 'all', label: 'Paid' },
  { id: 'none', label: 'Not paid' },
];

function Field({ onChange = vi.fn() }: { onChange?: (value: string) => void }) {
  const [value, setValue] = useState('any');
  return (
    <SelectField
      label="Paid"
      value={value}
      options={options}
      onChange={(id) => {
        setValue(id);
        onChange(id);
      }}
    />
  );
}

describe('select field', () => {
  it('shows the chosen option on a button named by its label', () => {
    render(<Field />);
    const button = screen.getByRole('button');
    expect(button).toHaveTextContent('All');
    expect(button).toHaveAccessibleName(/Paid/);
    expect(button).toHaveClass('rl-field__input');
  });

  it('opens the options and reports the one chosen', async () => {
    const onChange = vi.fn();
    const user = userEvent.setup();
    render(<Field onChange={onChange} />);
    await user.click(screen.getByRole('button'));
    const listbox = await screen.findByRole('listbox');
    expect(listbox).toBeInTheDocument();
    expect(
      screen.getAllByRole('option').map((option) => option.textContent),
    ).toEqual(['All', 'Paid', 'Not paid']);
    expect(screen.getByRole('option', { name: 'All' })).toHaveAttribute(
      'aria-selected',
      'true',
    );

    await user.click(screen.getByRole('option', { name: 'Not paid' }));
    expect(onChange).toHaveBeenCalledExactlyOnceWith('none');
    expect(screen.queryByRole('listbox')).not.toBeInTheDocument();
    expect(screen.getByRole('button')).toHaveTextContent('Not paid');
  });

  it('is chosen from the keyboard', async () => {
    const onChange = vi.fn();
    const user = userEvent.setup();
    render(<Field onChange={onChange} />);
    await user.tab();
    await user.keyboard('{ArrowDown}');
    await screen.findByRole('listbox');
    await user.keyboard('{ArrowDown}{Enter}');
    expect(onChange).toHaveBeenCalledExactlyOnceWith('all');
  });

  it('does not report choosing the option already chosen', async () => {
    const onChange = vi.fn();
    const user = userEvent.setup();
    render(<Field onChange={onChange} />);
    await user.click(screen.getByRole('button'));
    await user.click(await screen.findByRole('option', { name: 'All' }));
    expect(onChange).not.toHaveBeenCalled();
  });

  it('refuses a value that is not an option', () => {
    expect(() =>
      render(
        <SelectField
          label="Paid"
          value="some"
          options={options}
          onChange={vi.fn()}
        />,
      ),
    ).toThrow('The value some is not one of the options');
  });
});
