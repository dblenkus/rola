import React from 'react';

import { ImageModel, PhotoLimits, SubmissionModel } from '../../models';
import type { InputChange } from '../../../../shared/ui/TextField';
import {
  descriptionMissing,
  fileProblem,
  sizeProblem,
  titleMissing,
  tooFewSeriesImages,
} from '../../utils/validate';

import ImageField, { slotNumber } from '../Image/ImageField';

import DescriptionField from './DescriptionField';
import SeriesGrid from './SeriesGrid';
import TitleField from './TitleField';

export interface SubmissionFieldProps {
  submission: SubmissionModel;
  limits: PhotoLimits;
  // The slot of the submission's first photograph in its theme, from 1.
  firstSlot: number;
  handleSubmissionChange: (payload: InputChange) => void;
  handleImageChange: (
    image_id: number,
    payload: { file: File | undefined },
  ) => void;
  // Called with the files dropped on a photograph's tile.
  handleFilesDrop: (image_id: number, files: File[]) => void;
}

// Whether a photograph is selected, read, and within the limits validation
// checks on upload, or already entered: the server accepted it. The cards
// show their check mark only then.
const imageAcceptable = (
  { file, size, stored, errors }: ImageModel,
  limits: PhotoLimits,
): boolean => {
  if (errors.file !== null) return false;
  if (stored) return true;
  return (
    file !== undefined &&
    size !== undefined &&
    fileProblem(file, limits) === null &&
    sizeProblem(size, limits) === null
  );
};

// A submission's photograph cards. A single photograph's card holds its
// title; a series lists its photographs, then one title and description for
// the set. The theme's grid holds the cards of single photographs; a series
// brings its own grid.
const SubmissionField: React.FC<SubmissionFieldProps> = ({
  submission,
  limits,
  firstSlot,
  handleSubmissionChange,
  handleImageChange,
  handleFilesDrop,
}) => {
  const { isSeries } = submission.meta;
  const titled = !!submission.title && submission.errors.title === null;
  // A series' photograph is complete only when the series would pass
  // validation: enough photographs, and its title and description.
  const seriesComplete =
    !tooFewSeriesImages(submission) &&
    !titleMissing(submission) &&
    !descriptionMissing(submission);

  const cards = submission.images.map((image, index) => {
    const slot = firstSlot + index;
    const { id } = image.meta;
    return (
      <li key={id} className="upload-card">
        <ImageField
          image={image}
          slot={slot}
          complete={
            imageAcceptable(image, limits) &&
            (isSeries ? seriesComplete : titled)
          }
          handleImageChange={(payload) => handleImageChange(id, payload)}
          handleFilesDrop={(files) => handleFilesDrop(id, files)}
        >
          {isSeries || (
            <TitleField
              submission={submission}
              slot={slotNumber(slot)}
              onChange={handleSubmissionChange}
            />
          )}
        </ImageField>
      </li>
    );
  });

  if (!isSeries) {
    return <>{cards}</>;
  }
  return (
    <>
      <ol className="upload-grid">{cards}</ol>
      <SeriesGrid
        titleField={
          <TitleField
            submission={submission}
            onChange={handleSubmissionChange}
          />
        }
        descriptionField={
          <DescriptionField
            submission={submission}
            onChange={handleSubmissionChange}
          />
        }
      />
    </>
  );
};

export default SubmissionField;
