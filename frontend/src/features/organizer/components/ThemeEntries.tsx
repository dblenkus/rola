import { useTranslation } from 'react-i18next';

import type { ContestStatistics } from '../../../shared/api/types';
import Table, {
  TableBody,
  TableCell,
  TableHead,
  TableRow,
} from '../../../shared/ui/Table';
import './ThemeEntries.css';

const columns = [
  ['organizer_overview_photos', 'photos'],
  ['organizer_overview_submissions', 'submissions'],
  ['organizer_overview_authors', 'authors'],
  ['organizer_overview_paid_submissions', 'paid_submissions'],
] as const;

// The entries of each theme in the theme order, and the contest's totals
// under them. An author with entries in two themes counts in both, so the
// total row's authors are the contest's, not the column's sum.
export default function ThemeEntries({
  statistics: { themes, totals },
  label,
}: {
  statistics: ContestStatistics;
  // The table's name, the heading above it.
  label: string;
}) {
  const { t } = useTranslation();
  return (
    <Table label={label}>
      <TableHead>
        <TableRow>
          <TableCell>{t('organizer_overview_theme')}</TableCell>
          {columns.map(([key]) => (
            <TableCell key={key} align="end">
              {t(key)}
            </TableCell>
          ))}
        </TableRow>
      </TableHead>
      <TableBody>
        {themes.map((theme) => (
          <TableRow key={theme.id}>
            <TableCell header>{theme.title}</TableCell>
            {columns.map(([key, field]) => (
              <TableCell key={key} align="end" label={t(key)}>
                {theme[field]}
              </TableCell>
            ))}
          </TableRow>
        ))}
        <TableRow className="organizer-theme-entries__total">
          <TableCell header>{t('organizer_overview_total')}</TableCell>
          {columns.map(([key, field]) => (
            <TableCell key={key} align="end" label={t(key)}>
              {totals[field]}
            </TableCell>
          ))}
        </TableRow>
      </TableBody>
    </Table>
  );
}
