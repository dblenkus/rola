import { render, screen } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import ExternalLink from './ExternalLink';

describe('external link', () => {
  it('opens its address in a new tab without a handle on this page', () => {
    render(<ExternalLink href="/contest/4/details">Public page</ExternalLink>);
    const link = screen.getByRole('link');
    expect(link).toHaveAttribute('href', '/contest/4/details');
    expect(link).toHaveAttribute('target', '_blank');
    expect(link).toHaveAttribute('rel', 'noopener noreferrer');
  });

  it('tells assistive technology that it opens a new tab', () => {
    render(<ExternalLink href="/contest/4/details">Public page</ExternalLink>);
    expect(
      screen.getByRole('link', { name: 'Public page (opens in a new tab)' }),
    ).toBeInTheDocument();
    expect(screen.getByText('(opens in a new tab)')).toHaveClass(
      'visually-hidden',
    );
  });

  it('marks the new tab with a decorative arrow after the text', () => {
    render(<ExternalLink href="/contest/4/details">Public page</ExternalLink>);
    const icon = screen.getByRole('link').querySelector('svg');
    expect(icon).toHaveAttribute('aria-hidden', 'true');
    expect(icon?.previousSibling).toHaveTextContent('Public page');
  });

  it('adds the given class to its own', () => {
    render(
      <ExternalLink href="/contest/4/details" className="small">
        Public page
      </ExternalLink>,
    );
    expect(screen.getByRole('link')).toHaveClass('ui-external-link', 'small');
  });
});
