import type { ReactNode } from 'react';
import { useTranslation } from 'react-i18next';
import Icon from './Icon';
import './ExternalLink.css';

interface ExternalLinkProps {
  href: string;
  // The link's text; the icon and the note for assistive technology follow
  // it.
  children: ReactNode;
  // Added to the link's own class, such as a type class.
  className?: string;
}

// A link that opens in a new tab, marked so by an arrow after its text and
// by a note that only assistive technology reads. The new page gets neither
// a handle on this one nor its address.
export default function ExternalLink({
  href,
  children,
  className,
}: ExternalLinkProps) {
  const { t } = useTranslation();
  return (
    <a
      className={
        className ? `ui-external-link ${className}` : 'ui-external-link'
      }
      href={href}
      target="_blank"
      rel="noopener noreferrer"
    >
      {children}
      <Icon name="arrow-up-right" className="ui-external-link__icon" />
      {/* The space keeps the note a word of its own in the link's name; a
          flex container draws no space between its items. */}{' '}
      <span className="visually-hidden">{t('ui_opens_in_new_tab')}</span>
    </a>
  );
}
