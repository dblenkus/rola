import { NavLink } from 'react-router';
import './TabNav.css';

export interface TabLink {
  to: string;
  label: string;
}

interface TabNavProps {
  // Names the navigation for assistive technology.
  label: string;
  tabs: readonly TabLink[];
}

// Links to the parts of one page, drawn as tabs. Each part is a route of its
// own, so the links work as links (opened in a new tab, bookmarked) and the
// browser's history steps through them.
export default function TabNav({ label, tabs }: TabNavProps) {
  return (
    <nav className="ui-tabnav" aria-label={label}>
      <div className="rl-tabs">
        {tabs.map(({ to, label: tabLabel }) => (
          // NavLink sets aria-current="page" on the tab of the current path
          // only, not on its sub-paths, which draws the tab as selected.
          <NavLink key={to} to={to} end className="rl-tabs__tab">
            {tabLabel}
          </NavLink>
        ))}
      </div>
    </nav>
  );
}
