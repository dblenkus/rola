import { useCallback, useState } from 'react';
import { useTranslation } from 'react-i18next';

import type { ContestAuthor, Theme } from '../../../shared/api/types';
import usePagination from '../../../shared/api/usePagination';
import Button from '../../../shared/ui/Button';
import Icon from '../../../shared/ui/Icon';
import LoadingProgress from '../../../shared/ui/LoadingProgress';
import Message from '../../../shared/ui/Message';
import Pagination, { type DisplayedRows } from '../../../shared/ui/Pagination';
import Table, {
  TableBody,
  TableCell,
  TableHead,
  TableRow,
} from '../../../shared/ui/Table';
import { getContestAuthors } from '../api';
import './ContestAuthors.css';

interface ContestAuthorsProps {
  contestId: number;
  // The contest's themes, in their order, which name an author's entries.
  themes: readonly Theme[];
  // The table's name, the heading above it.
  label: string;
}

// The authors with an entry in the contest, a page at a time: each one's
// name, club or school, photos per theme and in total, and whether their
// submission sets are paid.
export default function ContestAuthors({
  contestId,
  themes,
  label,
}: ContestAuthorsProps) {
  const { t } = useTranslation();
  const [reloadKey, setReloadKey] = useState(0);
  const source = useCallback(
    (page: number, pageSize: number) =>
      getContestAuthors(contestId, page, pageSize),
    [contestId],
  );
  const {
    error,
    isLoading,
    data: authors,
    count,
    page,
    pageSize,
    changePage,
    changePageSize,
  } = usePagination<ContestAuthor>({ source, reloadKey });

  if (error !== null) {
    return (
      <div className="organizer-authors__failure">
        <Message severity="error">{error}</Message>
        <Button onPress={() => setReloadKey((key) => key + 1)}>
          {t('organizer_account_retry')}
        </Button>
      </div>
    );
  }
  if (isLoading) return <LoadingProgress />;
  if (count === 0) {
    return (
      <p className="organizer-authors__empty body">
        {t('organizer_overview_no_authors')}
      </p>
    );
  }

  const titles = new Map(themes.map(({ id, title }) => [id, title]));
  const perTheme = (author: ContestAuthor): string =>
    author.themes
      .map(({ theme, photos }) => {
        const title = titles.get(theme);
        if (title === undefined) {
          throw new Error(
            `The author ${author.id} has entries in theme ${theme}, which the contest does not have`,
          );
        }
        return `${title} ${photos}`;
      })
      .join(' · ');

  // With one theme the photos per theme are the photo total.
  const perThemeShown = themes.length > 1;

  return (
    <>
      <Table label={label}>
        <TableHead>
          <TableRow>
            <TableCell>{t('organizer_overview_author')}</TableCell>
            <TableCell>{t('organizer_overview_club_school')}</TableCell>
            {perThemeShown && (
              <TableCell>{t('organizer_overview_per_theme')}</TableCell>
            )}
            <TableCell align="end">{t('organizer_overview_photos')}</TableCell>
            <TableCell>{t('organizer_overview_paid')}</TableCell>
          </TableRow>
        </TableHead>
        <TableBody>
          {authors.map((author) => {
            const affiliation = [author.club, author.school]
              .filter((value) => value?.trim())
              .join(', ');
            return (
              <TableRow key={author.id}>
                <TableCell header>
                  {author.first_name} {author.last_name}
                </TableCell>
                <TableCell label={t('organizer_overview_club_school')}>
                  {affiliation || (
                    <span className="organizer-authors__none">
                      {t('organizer_review_none')}
                    </span>
                  )}
                </TableCell>
                {perThemeShown && (
                  <TableCell label={t('organizer_overview_per_theme')}>
                    {perTheme(author)}
                  </TableCell>
                )}
                <TableCell align="end" label={t('organizer_overview_photos')}>
                  {author.photos}
                </TableCell>
                <TableCell label={t('organizer_overview_paid')}>
                  <span
                    className={`organizer-authors__paid organizer-authors__paid--${author.paid}`}
                  >
                    {author.paid === 'all' && <Icon name="check" />}
                    {t(`organizer_overview_paid_${author.paid}`)}
                  </span>
                </TableCell>
              </TableRow>
            );
          })}
        </TableBody>
      </Table>
      <Pagination
        rowsPerPageOptions={[20, 50, 100]}
        count={count}
        rowsPerPage={pageSize}
        page={page}
        onPageChange={changePage}
        onRowsPerPageChange={changePageSize}
        labelRowsPerPage={t('rows_per_page')}
        labelDisplayedRows={({ from, to, count: total }: DisplayedRows) =>
          t('displayed_rows', { from, to, total })
        }
      />
    </>
  );
}
