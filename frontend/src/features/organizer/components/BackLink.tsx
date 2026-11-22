import type { ReactNode } from 'react';
import { Link } from 'react-router';
import Icon from '../../../shared/ui/Icon';
import './BackLink.css';

// The way up from an organizer page to the page above it, as a chevron and
// its words on the line above the page's title.
export default function BackLink({
  to,
  children,
}: {
  to: string;
  children: ReactNode;
}) {
  return (
    <Link className="organizer-back small" to={to}>
      <Icon name="chevron-left" size={16} />
      {children}
    </Link>
  );
}
