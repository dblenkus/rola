import axios from 'axios';

import { AppThunk } from '../../../app/store';
import {
  addNotificationError,
  addNotificationInfo,
  addNotificationSuccess,
  addNotificationWarning,
} from '../../notifications';

import i18n from '../../../app/i18n/config';
import {
  authorizationHeader,
  loadToken,
  rejectToken,
} from '../../../shared/api/token';
import { hasPhoto } from '../utils/image';
import imageReader from '../utils/imageReader';
import upload, { saveEdit, SessionChanged } from '../utils/upload';
import validate from '../utils/validate';

import {
  uploadComplete,
  uploadSetContest,
  uploadSetUploading,
  uploadUnsetUploading,
} from './reducer';
import { imageReading, imageStore } from './reducerImage';
import { getEmptyImageError } from './utils';
import type { ImageSize } from '../models';

export {
  uploadComplete,
  uploadEdit,
  uploadInit,
  uploadReset,
  uploadSetContest,
  uploadSetUploading,
  uploadUnsetUploading,
} from './reducer';
export { authorUpdate } from './reducerAuthor';
export { imageInit, imageStore } from './reducerImage';
export { submissionInit, submissionUpdate } from './reducerSubmission';
export { themeInit } from './reducerTheme';

// Tokens are never extended, and the photographs sent before a token
// expires mid-upload stay stored without a submission. An upload therefore
// starts only with a session that should outlast it.
const uploadSessionMargin = 60 * 60_000;

// Resolves to whether the form was uploaded, or for an edit form saved.
export const uploadSubmit =
  (): AppThunk<Promise<boolean>> => async (dispatch, getState) => {
    const { contest, uploadKey, editing } = getState().upload;
    if (uploadKey === null) {
      throw new Error('No upload form is open');
    }
    // Without a session the view sends the user to the login page, which
    // returns to this form.
    const session = loadToken();
    if (!session) {
      return false;
    }
    // Another account signed in before the view followed it; its form
    // opens next.
    if (session.email !== getState().upload.owner) {
      return false;
    }
    if (Date.parse(session.expires) - Date.now() < uploadSessionMargin) {
      rejectToken(authorizationHeader(session.token));
      dispatch(addNotificationWarning(i18n.t('session_expiring')));
      return false;
    }
    // The user may open another form while this one uploads; the outcome
    // of this upload must leave that form alone.
    const current = () => getState().upload.uploadKey === uploadKey;

    dispatch(uploadSetUploading());
    try {
      const newContest = await validate(contest);
      if (newContest.errors.hasError) {
        if (current()) {
          dispatch(uploadSetContest(newContest));
        }
        return false;
      }
      if (editing) {
        await saveEdit(contest, session, editing.setId);
        if (current()) {
          dispatch(uploadComplete(uploadKey));
        }
        dispatch(addNotificationSuccess(i18n.t('edit_saved')));
        return true;
      }
      const alreadyStored = await upload(contest, session, uploadKey);
      if (current()) {
        dispatch(uploadComplete(uploadKey));
      }
      if (alreadyStored) {
        // An earlier attempt was stored although its response was lost;
        // changes made to the form since then were not applied.
        dispatch(addNotificationInfo(i18n.t('upload_already_received')));
      } else {
        // The form's view may have been left or replaced during the upload.
        dispatch(
          addNotificationSuccess(
            i18n.t('upload_succeeded', { contest: contest.meta.title }),
          ),
        );
      }
      return true;
    } catch (error) {
      // The view follows the changed session; there is nothing to report.
      if (error instanceof SessionChanged) {
        return false;
      }
      if (!axios.isAxiosError(error)) {
        throw error;
      }
      // The server checks the contest's entry window when the submission
      // set is created or edited, and the contest may have closed since the
      // form opened.
      const entryUrl = editing
        ? `/submission-sets/${editing.setId}`
        : '/submission-sets';
      const closed =
        error.config?.url === entryUrl && error.response?.status === 403;
      let message = 'upload_failed';
      if (closed) {
        message = editing ? 'edit_contest_closed' : 'upload_contest_closed';
      }
      if (current()) {
        dispatch(addNotificationError(i18n.t(message)));
      }
      return false;
    } finally {
      if (current()) {
        dispatch(uploadUnsetUploading());
      }
    }
  };

// Counts the choices made for each photograph slot of each form. Reading a
// large photograph takes long enough for the user to remove it or choose
// another, and only the latest choice may fill the slot.
const imageChoices = new Map<string, number>();

const slotKey = (
  uploadKey: string | null,
  theme_id: number,
  submission_id: number,
  image_id: number,
): string => `${uploadKey}:${theme_id}:${submission_id}:${image_id}`;

export const imageUpdate =
  (
    theme_id: number,
    submission_id: number,
    image_id: number,
    payload: { file: File | undefined },
  ): AppThunk<Promise<void>> =>
  async (dispatch, getState) => {
    const { file } = payload;
    const { uploadKey } = getState().upload;
    const slot = slotKey(uploadKey, theme_id, submission_id, image_id);
    const choice = (imageChoices.get(slot) ?? 0) + 1;
    imageChoices.set(slot, choice);
    let url = '';
    let errors = getEmptyImageError();
    let size: ImageSize | undefined;
    if (file) {
      // The slot shows the read and is taken, so photographs added
      // meanwhile go to other slots.
      dispatch(imageReading(theme_id, submission_id, image_id));
      try {
        // Validation reads the same width and height.
        const { src, width, height } = await imageReader(file);
        url = src;
        size = { width, height };
      } catch {
        // The browser cannot decode it, for example HEIC data saved as .jpg.
        // The slot takes the file with the error rather than keeping an
        // earlier choice the entrant meant to replace.
        errors = { file: i18n.t('invalid_file'), hasError: true };
      }
    }
    // A later choice, or another form, replaced this one during the read.
    if (
      imageChoices.get(slot) !== choice ||
      getState().upload.uploadKey !== uploadKey
    ) {
      return;
    }
    dispatch(
      imageStore(theme_id, submission_id, image_id, {
        file,
        url,
        errors,
        ...(size && { size }),
      }),
    );
  };

// A photograph slot of a theme.
export interface SlotRef {
  submissionId: number;
  imageId: number;
}

// Puts several photographs into a theme's slots in slot order, each through
// imageUpdate. From a given slot, the first photograph replaces that slot's
// and the rest go to the empty slots after it, then to those before it;
// otherwise they go to the empty slots from the first. Only a theme without
// an empty slot leaves photographs out; returns how many.
export const themeFilesAdd =
  (
    theme_id: number,
    files: readonly File[],
    from?: SlotRef,
  ): AppThunk<number> =>
  (dispatch, getState) => {
    const { contest } = getState().upload;
    const theme = contest.themes.find(({ meta }) => meta.id === theme_id);
    if (!theme) {
      throw new Error(`The form has no theme ${theme_id}`);
    }
    const slots = theme.submissions.flatMap(({ meta, images }) =>
      images.map((image) => ({
        submissionId: meta.id,
        imageId: image.meta.id,
        taken: hasPhoto(image) || image.reading === true,
      })),
    );
    const start = from
      ? slots.findIndex(
          ({ submissionId, imageId }) =>
            submissionId === from.submissionId && imageId === from.imageId,
        )
      : 0;
    if (start === -1) {
      throw new Error(`Theme ${theme_id} has no such slot`);
    }
    const targets = [...slots.slice(start), ...slots.slice(0, start)].filter(
      ({ taken }, index) => (from && index === 0) || !taken,
    );
    for (const [index, target] of targets.entries()) {
      const file = files[index];
      if (file === undefined) break;
      void dispatch(
        imageUpdate(theme_id, target.submissionId, target.imageId, { file }),
      );
    }
    return Math.max(0, files.length - targets.length);
  };
