import React, { useContext, useEffect, useRef, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { useNavigate, useParams } from 'react-router';

import { useAppDispatch, useAppSelector } from '../../../app/store';
import fetchAll from '../../../shared/api/fetchAll';
import { requestError } from '../../../shared/api/errors';
import LoadingProgress from '../../../shared/ui/LoadingProgress';
import Message from '../../../shared/ui/Message';
import Page from '../../../shared/ui/Page';
import type { InputChange } from '../../../shared/ui/TextField';
import { userContext } from '../../auth';
import { getContest } from '../../contests';

import { getAuthorSubmissionSets } from '../api';
import ContestField from '../components/Contest/ContestField';
import type { DateChange } from '../models';
import {
  authorUpdate,
  imageUpdate,
  submissionUpdate,
  themeFilesAdd,
  uploadEdit,
  uploadSubmit,
  type SlotRef,
} from '../state/actions';

interface EditEntriesViewProps {
  account: string;
  contestId: number;
  authorId: number;
  onSaved: () => void;
}

// The page before its form can be shown, or without one.
function Waiting({ children }: { children: React.ReactNode }) {
  const { t } = useTranslation();
  return (
    <Page title={t('edit_entry')} titleHidden>
      {children}
    </Page>
  );
}

// The upload form on an author's entries in a contest, which saves them as
// the author's whole entry there.
function EditEntriesView({
  account,
  contestId,
  authorId,
  onSaved,
}: EditEntriesViewProps) {
  const { t } = useTranslation();
  const dispatch = useAppDispatch();
  const upload = useAppSelector((state) => state.upload);
  const [error, setError] = useState<string | null>(null);
  const [notFound, setNotFound] = useState(false);
  // The form this view last showed. Only its save moves the view on: a save
  // can finish after the view was left for another form.
  const shownKey = useRef<string | null>(null);

  useEffect(() => {
    // The entries can load after this view was left for another contest,
    // author or account; opening their form then would replace the one on
    // screen.
    let active = true;
    const load = async () => {
      try {
        const [{ data: contest }, loaded] = await Promise.all([
          getContest(String(contestId)),
          fetchAll(() => getAuthorSubmissionSets(contestId, authorId)),
        ]);
        if (!active) return;
        // A set whose submissions were all deleted is a withdrawn upload,
        // not an entry to edit or to save into.
        const sets = loaded.filter(({ submissions }) => submissions.length > 0);
        if (sets.length === 0) {
          setNotFound(true);
          return;
        }
        dispatch(uploadEdit(contest, account, sets));
      } catch (caught) {
        if (!active) return;
        setError(requestError(caught));
      }
    };
    void load();
    return () => {
      active = false;
    };
  }, [dispatch, account, contestId, authorId]);

  // Until the form is opened for this entry and account, the store may hold
  // another form, which must not be shown or submitted here.
  const shown =
    upload.owner === account &&
    upload.contestId === contestId &&
    upload.editing?.authorId === authorId;

  // Runs before the effect below records a newer form: a completed save
  // empties the form, so the key recorded is still the saved form's.
  const { uploadedKey } = upload;
  useEffect(() => {
    if (uploadedKey !== null && uploadedKey === shownKey.current) {
      onSaved();
    }
  }, [uploadedKey, onSaved]);

  useEffect(() => {
    if (shown) {
      shownKey.current = upload.uploadKey;
    }
  }, [shown, upload.uploadKey]);

  if (error)
    return (
      <Waiting>
        <Message severity="error">{error}</Message>
      </Waiting>
    );
  if (notFound)
    return (
      <Page title={t('edit_entry')}>
        <p className="body">{t('edit_entry_not_found')}</p>
      </Page>
    );
  if (!shown)
    return (
      <Waiting>
        <LoadingProgress />
      </Waiting>
    );

  return (
    <ContestField
      contestId={contestId}
      contest={upload.contest}
      editing
      handleAuthorChange={(payload: InputChange | DateChange) =>
        dispatch(authorUpdate(payload))
      }
      handleSubmissionChange={(themeId, submissionId, payload) =>
        dispatch(submissionUpdate(themeId, submissionId, payload))
      }
      handleImageChange={(themeId, submissionId, imageId, payload) =>
        void dispatch(imageUpdate(themeId, submissionId, imageId, payload))
      }
      handleFilesAdd={(themeId: number, files: File[], from?: SlotRef) =>
        dispatch(themeFilesAdd(themeId, files, from))
      }
      handleSubmit={() => void dispatch(uploadSubmit())}
      uploading={upload.uploading}
    />
  );
}

export default function EditEntries() {
  const params = useParams();
  const navigate = useNavigate();
  const { user } = useContext(userContext);
  const { contestId, authorId } = params;
  if (!contestId || !authorId) {
    throw new Error('Missing contestId or authorId route parameter');
  }
  if (!user) {
    throw new Error('The edit form needs a session');
  }
  const onSaved = React.useCallback(
    () => navigate('/user/submissions', { replace: true }),
    [navigate],
  );
  return (
    <EditEntriesView
      // Opened afresh for another entry, and when another account signs in,
      // from another tab too.
      key={`${user.email} ${contestId} ${authorId}`}
      account={user.email}
      contestId={Number(contestId)}
      authorId={Number(authorId)}
      onSaved={onSaved}
    />
  );
}
