import { useCallback, useEffect, useState, type ReactNode } from 'react';
import { useTranslation } from 'react-i18next';
import { Link, useLocation, useSearchParams } from 'react-router';

import type { ContestAuthor, Theme } from '../../../shared/api/types';
import usePagination from '../../../shared/api/usePagination';
import Button from '../../../shared/ui/Button';
import Icon from '../../../shared/ui/Icon';
import LoadingProgress from '../../../shared/ui/LoadingProgress';
import Message from '../../../shared/ui/Message';
import Pagination, { type DisplayedRows } from '../../../shared/ui/Pagination';
import SearchField from '../../../shared/ui/SearchField';
import SelectField from '../../../shared/ui/SelectField';
import Table, {
  TableBody,
  TableCell,
  TableHead,
  TableRow,
} from '../../../shared/ui/Table';
import { getContestAuthors, type AuthorsPaid } from '../api';
import { authorLinkState, authorPath } from '../authorPage';
import './ContestAuthors.css';

interface ContestAuthorsProps {
  contestId: number;
  // The contest's themes, in their order, which name an author's entries.
  themes: readonly Theme[];
  // The table's name, the heading above it.
  label: string;
}

// How long the search waits after the last keystroke before it asks.
const SEARCH_DELAY_MS = 300;

const paidStates: readonly AuthorsPaid[] = ['all', 'some', 'none'];

// The payment filter's option for every author, whatever they paid.
const ANY_PAID = 'any';

function paidFilter(value: string | null): AuthorsPaid | null {
  return paidStates.find((state) => state === value) ?? null;
}

// The authors with an entry in the contest, a page at a time: each one's
// name, which links to their entries, club or school, photos per theme and
// in total, and whether their submission sets are paid. A search and a
// payment filter narrow the list. They live in the page's URL, as `q` and
// `paid`, so that the way back from an author's page restores them; the
// search reaches the URL once typing pauses.
export default function ContestAuthors({
  contestId,
  themes,
  label,
}: ContestAuthorsProps) {
  const { t } = useTranslation();
  const { search: locationSearch } = useLocation();
  const [searchParams, setSearchParams] = useSearchParams();
  const search = searchParams.get('q') ?? '';
  const paid = paidFilter(searchParams.get('paid'));
  const filtered = search !== '' || paid !== null;

  // The field's text, ahead of the URL while typing. `committed` is the
  // search that the text last went to the URL as; a URL search that differs
  // from it came from elsewhere and replaces the text.
  const [text, setText] = useState(search);
  const [committed, setCommitted] = useState(search);
  if (search !== committed) {
    setCommitted(search);
    setText(search);
  }

  const changeParams = useCallback(
    (changes: { q?: string; paid?: AuthorsPaid | null }) => {
      setSearchParams(
        (previous) => {
          const next = new URLSearchParams(previous);
          for (const [name, value] of Object.entries(changes)) {
            if (value === null || value === '') next.delete(name);
            else next.set(name, value);
          }
          return next;
        },
        // Typing and choosing are not steps for Back to retrace.
        { replace: true },
      );
    },
    [setSearchParams],
  );

  useEffect(() => {
    const wanted = text.trim();
    if (wanted === search) return;
    const timer = setTimeout(() => {
      setCommitted(wanted);
      changeParams({ q: wanted });
    }, SEARCH_DELAY_MS);
    return () => clearTimeout(timer);
  }, [text, search, changeParams]);

  const clearFilters = (): void => {
    setText('');
    setCommitted('');
    changeParams({ q: '', paid: null });
  };

  const [reloadKey, setReloadKey] = useState(0);
  // Other filters make a new source, which starts from the first page.
  const source = useCallback(
    (page: number, pageSize: number) =>
      getContestAuthors(contestId, { search, paid }, page, pageSize),
    [contestId, search, paid],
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

  // The filters show once there is something to filter, and stay while the
  // list reloads or matches no one, so the search keeps its focus. A contest
  // without authors shows only that it has none.
  const [filtersShown, setFiltersShown] = useState(false);
  if (!filtersShown && (filtered || (!isLoading && count > 0))) {
    setFiltersShown(true);
  }

  let list: ReactNode;
  if (error !== null) {
    list = (
      <div className="organizer-authors__failure">
        <Message severity="error">{error}</Message>
        <Button onPress={() => setReloadKey((key) => key + 1)}>
          {t('organizer_account_retry')}
        </Button>
      </div>
    );
  } else if (isLoading) {
    list = <LoadingProgress />;
  } else if (count === 0 && filtered) {
    list = (
      <div className="organizer-authors__no-match">
        <p className="organizer-authors__empty body">
          {t('organizer_overview_no_match')}
        </p>
        <Button onPress={clearFilters}>
          {t('organizer_overview_clear_filters')}
        </Button>
      </div>
    );
  } else if (count === 0) {
    list = (
      <p className="organizer-authors__empty body">
        {t('organizer_overview_no_authors')}
      </p>
    );
  } else {
    list = (
      <>
        <AuthorTable
          contestId={contestId}
          authors={authors}
          themes={themes}
          label={label}
          linkState={authorLinkState(locationSearch)}
        />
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

  return (
    <>
      {filtersShown && (
        <div
          className="organizer-authors__filters"
          role="search"
          aria-label={t('organizer_overview_filters')}
        >
          <div className="organizer-authors__search">
            <SearchField
              label={t('organizer_overview_search')}
              value={text}
              onChange={setText}
            />
          </div>
          <div className="organizer-authors__paid-filter">
            <SelectField
              label={t('organizer_overview_paid')}
              value={paid ?? ANY_PAID}
              options={[
                { id: ANY_PAID, label: t('organizer_overview_paid_any') },
                ...paidStates.map((state) => ({
                  id: state,
                  label: t(`organizer_overview_paid_${state}`),
                })),
              ]}
              onChange={(value) => changeParams({ paid: paidFilter(value) })}
            />
          </div>
        </div>
      )}
      {list}
    </>
  );
}

interface AuthorTableProps {
  contestId: number;
  authors: readonly ContestAuthor[];
  themes: readonly Theme[];
  label: string;
  // The state of the links to the authors' pages.
  linkState: ReturnType<typeof authorLinkState>;
}

function AuthorTable({
  contestId,
  authors,
  themes,
  label,
  linkState,
}: AuthorTableProps) {
  const { t } = useTranslation();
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
                <Link to={authorPath(contestId, author.id)} state={linkState}>
                  {author.first_name} {author.last_name}
                </Link>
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
  );
}
