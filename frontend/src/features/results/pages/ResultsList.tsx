import React, { useEffect, useState } from 'react';
import { useTranslation } from 'react-i18next';

import { requestError } from '../../../shared/api/errors';
import fetchAll from '../../../shared/api/fetchAll';
import { Contest } from '../../../shared/api/types';
import Button from '../../../shared/ui/Button';
import LoadingProgress from '../../../shared/ui/LoadingProgress';
import Message from '../../../shared/ui/Message';
import Page from '../../../shared/ui/Page';
import Table, {
  TableBody,
  TableCell,
  TableRow,
} from '../../../shared/ui/Table';
import { getContestsWithResults } from '../../contests';
import './ResultsList.css';

// The most recently published results come first.
const byPublishDate = (a: Contest, b: Contest): number =>
  Date.parse(b.publish_date) - Date.parse(a.publish_date) || b.id - a.id;

const ResultsListView: React.FC = () => {
  const { t } = useTranslation();
  const [contests, setContests] = useState<Contest[] | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    fetchAll(getContestsWithResults)
      .then((all) => setContests([...all].sort(byPublishDate)))
      .catch((error: unknown) => setError(requestError(error)));
  }, []);

  let content: React.ReactNode;
  if (error) {
    content = <Message severity="error">{error}</Message>;
  } else if (!contests) {
    content = <LoadingProgress />;
  } else if (contests.length === 0) {
    content = <p className="body results-note">{t('no_published_results')}</p>;
  } else {
    content = (
      <Table>
        <TableBody>
          {contests.map((contest) => (
            <TableRow key={contest.id}>
              <TableCell header>{contest.title}</TableCell>
              <TableCell align="end">
                <Button
                  to={`/results/contest/${contest.id}`}
                  aria-label={t('results_view_contest', {
                    contest: contest.title,
                  })}
                >
                  {t('view')}
                </Button>
              </TableCell>
            </TableRow>
          ))}
        </TableBody>
      </Table>
    );
  }

  return <Page title={t('results')}>{content}</Page>;
};

export default ResultsListView;
