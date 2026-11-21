import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter } from 'react-router';
import { describe, expect, it } from 'vitest';
import TabNav from './TabNav';

const tabs = [
  { to: '/contests/7', label: 'Details' },
  { to: '/contests/7/themes', label: 'Themes' },
  { to: '/contests/7/texts', label: 'Texts' },
];

function renderAt(path: string) {
  render(
    <MemoryRouter initialEntries={[path]}>
      <TabNav label="Contest" tabs={tabs} />
    </MemoryRouter>,
  );
}

describe('tab navigation', () => {
  it('is a navigation landmark of links drawn as tabs', () => {
    renderAt('/contests/7');
    const nav = screen.getByRole('navigation', { name: 'Contest' });
    const links = screen.getAllByRole('link');
    expect(links.map((link) => link.textContent)).toEqual([
      'Details',
      'Themes',
      'Texts',
    ]);
    for (const link of links) {
      expect(nav).toContainElement(link);
      expect(link).toHaveClass('rl-tabs__tab');
      expect(link.parentElement).toHaveClass('rl-tabs');
    }
    expect(screen.getByRole('link', { name: 'Themes' })).toHaveAttribute(
      'href',
      '/contests/7/themes',
    );
  });

  it('marks only the tab of the current path as the current page', () => {
    renderAt('/contests/7/themes');
    expect(screen.getByRole('link', { name: 'Themes' })).toHaveAttribute(
      'aria-current',
      'page',
    );
    // The first tab's path is a prefix of the others, but it is not current.
    expect(screen.getByRole('link', { name: 'Details' })).not.toHaveAttribute(
      'aria-current',
    );
    expect(screen.getByRole('link', { name: 'Texts' })).not.toHaveAttribute(
      'aria-current',
    );
  });

  it('moves the current page to the chosen tab', async () => {
    renderAt('/contests/7');
    const user = userEvent.setup();
    expect(screen.getByRole('link', { name: 'Details' })).toHaveAttribute(
      'aria-current',
      'page',
    );
    await user.click(screen.getByRole('link', { name: 'Texts' }));
    expect(screen.getByRole('link', { name: 'Texts' })).toHaveAttribute(
      'aria-current',
      'page',
    );
    expect(screen.getByRole('link', { name: 'Details' })).not.toHaveAttribute(
      'aria-current',
    );
  });
});
