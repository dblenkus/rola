import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { useState } from 'react';
import { describe, expect, it, vi } from 'vitest';
import SearchField from './SearchField';

function Field({
  initial = '',
  onChange = vi.fn(),
}: {
  initial?: string;
  onChange?: (value: string) => void;
}) {
  const [value, setValue] = useState(initial);
  return (
    <SearchField
      label="Search authors"
      value={value}
      onChange={(text) => {
        setValue(text);
        onChange(text);
      }}
    />
  );
}

describe('search field', () => {
  it('is a labelled search box that reports what is typed', async () => {
    const onChange = vi.fn();
    const user = userEvent.setup();
    render(<Field onChange={onChange} />);
    const input = screen.getByRole('searchbox', { name: 'Search authors' });
    expect(input).toHaveClass('rl-field__input');

    await user.type(input, 'ana');
    expect(input).toHaveValue('ana');
    expect(onChange).toHaveBeenLastCalledWith('ana');
  });

  it('clears the text with its button, which shows only while there is text', async () => {
    const onChange = vi.fn();
    const user = userEvent.setup();
    const { container } = render(<Field initial="ana" onChange={onChange} />);
    const field = container.querySelector('.ui-search');
    expect(field).not.toHaveAttribute('data-empty');

    await user.click(screen.getByRole('button', { name: 'Clear search' }));
    expect(screen.getByRole('searchbox')).toHaveValue('');
    expect(onChange).toHaveBeenLastCalledWith('');
    // The stylesheet hides the button of an empty field.
    expect(field).toHaveAttribute('data-empty');
  });

  it('clears the text on Escape', async () => {
    const onChange = vi.fn();
    const user = userEvent.setup();
    render(<Field initial="ana" onChange={onChange} />);
    await user.click(screen.getByRole('searchbox'));
    await user.keyboard('{Escape}');
    expect(screen.getByRole('searchbox')).toHaveValue('');
    expect(onChange).toHaveBeenLastCalledWith('');
  });

  it('keeps the clear button out of the tab order', async () => {
    const user = userEvent.setup();
    render(
      <>
        <Field initial="ana" />
        <button type="button">After</button>
      </>,
    );
    await user.tab();
    expect(screen.getByRole('searchbox')).toHaveFocus();
    await user.tab();
    expect(screen.getByRole('button', { name: 'After' })).toHaveFocus();
  });
});
