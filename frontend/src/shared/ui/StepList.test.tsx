import { render, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import StepList from './StepList';

const steps = ['Basics', 'Themes', 'Texts', 'Review'];

function renderAt(current: number, onSelect = vi.fn()) {
  render(
    <StepList
      label="Steps"
      steps={steps}
      current={current}
      onSelect={onSelect}
    />,
  );
  return onSelect;
}

describe('step list', () => {
  it('is a navigation landmark with an ordered list of the steps', () => {
    renderAt(1);
    const nav = screen.getByRole('navigation', { name: 'Steps' });
    const items = within(nav).getAllByRole('listitem');
    expect(items.map((item) => item.textContent)).toEqual([
      '1Basics',
      '2Themes',
      '3Texts',
      '4Review',
    ]);
    expect(within(nav).getByRole('list').tagName).toBe('OL');
  });

  it('marks only the current step', () => {
    renderAt(2);
    const items = screen.getAllByRole('listitem');
    expect(items.map((item) => item.getAttribute('aria-current'))).toEqual([
      null,
      null,
      'step',
      null,
    ]);
    expect(items[2]).toHaveClass('ui-steps__step--current');
  });

  it('says which step of how many is current', () => {
    renderAt(1);
    expect(
      within(screen.getByRole('navigation')).getByText('Step 2 of 4'),
    ).toHaveClass('ui-steps__count');
  });

  it('goes back to an earlier step, and offers no later one', async () => {
    const onSelect = renderAt(2);
    const user = userEvent.setup();
    expect(
      screen.getAllByRole('button').map((button) => button.textContent),
    ).toEqual(['1Basics', '2Themes']);
    await user.click(screen.getByRole('button', { name: 'Themes' }));
    expect(onSelect).toHaveBeenCalledWith(1);
    await user.click(screen.getByRole('button', { name: 'Basics' }));
    expect(onSelect).toHaveBeenLastCalledWith(0);
  });

  it('has no buttons at the first step', () => {
    renderAt(0);
    expect(screen.queryByRole('button')).not.toBeInTheDocument();
    expect(screen.getByText('Step 1 of 4')).toBeInTheDocument();
  });

  it('refuses a current step that is not one of the steps', () => {
    expect(() => renderAt(4)).toThrow(
      "StepList: current must be a step's index below 4, not 4",
    );
  });
});
