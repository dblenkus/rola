import { createSlice, isAnyOf, type PayloadAction } from '@reduxjs/toolkit';

import { SubmissionMeta, SubmissionModel } from '../models';
import type { InputChange } from '../../../shared/ui/TextField';
import imageReducer, {
  imageInit,
  imageReading,
  imageStore,
} from './reducerImage';
import { titleFromFileName } from '../utils/fileTitle';
import { anyImage } from '../utils/image';
import { getEmptySubmission } from './utils';

// The submission an action is for; the upload and theme reducers route the
// action to that submission by it.
export interface SubmissionTarget {
  themeId: number;
  submissionId: number;
}

interface RequiredFields {
  titleRequired: boolean;
  descriptionRequired: boolean;
}

// A selected photograph needs a title, and a series needs both texts once it
// has a photograph or either text. Derived from the whole submission so that
// clearing one field cannot lift a requirement the rest of it sets.
export const requiredFields = ({
  meta,
  title,
  description,
  images,
}: SubmissionModel): RequiredFields => {
  const photographed = anyImage(images);
  return {
    titleRequired: photographed || (meta.isSeries && !!description),
    descriptionRequired: meta.isSeries && (photographed || !!title),
  };
};

const nameTitle = (file: File | undefined): string | null =>
  file ? titleFromFileName(file.name) : null;

// The title after a single photograph's slot takes a file, or is emptied.
// The file name gives the title unless the entrant wrote one: a title the
// slot's earlier file gave follows the file, so a changed or removed
// photograph does not keep it. A series' one title is the entrant's, and so
// is the title of an entered photograph that a new file replaces, as it has
// no file name.
const fileTitle = (
  { meta, title, images }: SubmissionModel,
  imageId: number,
  file: File | undefined,
): string => {
  const earlier = images.find((image) => image.meta.id === imageId)?.file;
  if (meta.isSeries || (title !== '' && title !== nameTitle(earlier))) {
    return title;
  }
  return nameTitle(file) ?? '';
};

const submissionSlice = createSlice({
  name: 'upload/submission',
  initialState: getEmptySubmission,
  reducers: {
    submissionInit: (state, action: PayloadAction<SubmissionMeta>) => {
      const { imageNumber } = action.payload;
      const imageMeta = {
        isNew: true,
        isChanged: false,
      };
      return {
        ...state,
        meta: action.payload,
        images: Array.from({ length: imageNumber }, (_, image_id) =>
          imageReducer(undefined, imageInit({ ...imageMeta, id: image_id })),
        ),
      };
    },
    submissionUpdate: {
      reducer: (
        state,
        action: PayloadAction<InputChange, string, SubmissionTarget>,
      ) => {
        const { name, value } = action.payload;
        const submission = { ...state, [name]: value };
        return {
          ...submission,
          meta: {
            ...state.meta,
            ...requiredFields(submission),
            isChanged: true,
          },
        };
      },
      prepare: (
        themeId: number,
        submissionId: number,
        payload: InputChange,
      ) => ({ payload, meta: { themeId, submissionId } }),
    },
  },
  extraReducers: (builder) => {
    builder.addMatcher(isAnyOf(imageStore, imageReading), (state, action) => {
      const images = state.images.map((image) => {
        return image.meta.id === action.meta.imageId
          ? imageReducer(image, action)
          : image;
      });
      // A single photograph's entered texts belong to its entered
      // photograph, and go with it when the slot is emptied.
      const enteredRemoved =
        imageStore.match(action) &&
        action.payload.file === undefined &&
        !state.meta.isSeries &&
        state.images.some(
          (image) =>
            image.meta.id === action.meta.imageId && image.stored !== undefined,
        );
      let { title, description } = state;
      if (enteredRemoved) {
        title = '';
        description = '';
      } else if (imageStore.match(action)) {
        title = fileTitle(state, action.meta.imageId, action.payload.file);
      }
      const submission = { ...state, title, description, images };
      return {
        ...submission,
        meta: {
          ...state.meta,
          ...requiredFields(submission),
          ...((title !== state.title || description !== state.description) && {
            isChanged: true,
          }),
        },
      };
    });
  },
});

export const { submissionInit, submissionUpdate } = submissionSlice.actions;
export default submissionSlice.reducer;
