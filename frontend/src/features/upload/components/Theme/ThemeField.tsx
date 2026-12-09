import React, { useRef, useState } from 'react';

import type { TFunction } from 'i18next';
import { useTranslation } from 'react-i18next';

import Button from '../../../../shared/ui/Button';
import Message from '../../../../shared/ui/Message';
import Strip from '../../../../shared/ui/Strip';
import SubmissionField from '../Submission/SubmissionField';

import { PhotoLimits, ThemeModel } from '../../models';
import type { SlotRef } from '../../state/actions';
import type { InputChange } from '../../../../shared/ui/TextField';
import {
  carriesFiles,
  droppedFiles,
  leavesElement,
} from '../../utils/dragFiles';
import { countImages } from '../../utils/image';
import { fileType, megabyte, minSeriesImages } from '../../utils/validate';

export interface ThemeFieldProps {
  theme: ThemeModel;
  limits: PhotoLimits;
  handleSubmissionChange: (submission_id: number, payload: InputChange) => void;
  handleImageChange: (
    submission_id: number,
    image_id: number,
    payload: { file: File | undefined },
  ) => void;
  // Puts photographs into the theme's slots from a slot, or into its empty
  // slots; returns how many did not fit.
  handleFilesAdd: (files: File[], from?: SlotRef) => number;
}

// Above this many photographs the segments are too small to count, so the
// strip runs continuously with the same figure.
const maxSegments = 10;

// The segment widths the design system draws: 22 px for up to five steps
// (its default), 16 px for seven, 12 px for ten.
const segmentWidth = (segments: number): { segmentWidth?: number } => {
  if (segments <= 5) return {};
  return { segmentWidth: segments <= 7 ? 16 : 12 };
};

// The rules a photograph must meet, as the theme's rules line lists them;
// an unset minimum is left out.
const photoRules = (
  t: TFunction,
  limits: PhotoLimits,
  count: number,
  isSeries: boolean,
): string =>
  [
    'JPEG',
    limits.minLongEdge === null
      ? t('upload_rule_long_edge_max', { maxEdge: limits.maxLongEdge })
      : t('upload_rule_long_edge', {
          minEdge: limits.minLongEdge,
          maxEdge: limits.maxLongEdge,
        }),
    limits.minShortEdge !== null &&
      t('upload_rule_short_edge', { minEdge: limits.minShortEdge }),
    t('upload_rule_size', { size: limits.maxFileSize / megabyte }),
    isSeries
      ? t('upload_rule_series', { count, minPhotos: minSeriesImages })
      : t('upload_rule_photos', { count }),
  ]
    .filter(Boolean)
    .join(' · ');

// A theme of the entry: its title, how many of its photographs are selected,
// the rules a photograph must meet, and its photograph cards. The theme's photo
// limit is the number of slots the form opened for it (its max_photos).
// Several photographs can be added at once, from the file picker or dropped
// on the section or a tile; the section says how many did not fit until the
// next add.
const ThemeField: React.FC<ThemeFieldProps> = ({
  theme,
  limits,
  handleSubmissionChange,
  handleImageChange,
  handleFilesAdd,
}) => {
  const { t } = useTranslation();
  const inputRef = useRef<HTMLInputElement>(null);
  const [notAdded, setNotAdded] = useState(0);
  const [dropTarget, setDropTarget] = useState(false);
  const images = theme.submissions.flatMap(({ images }) => images);
  const total = images.length;
  const selected = countImages(images);
  const isSeries = theme.submissions.some(({ meta }) => meta.isSeries);
  const count = t('upload_photo_count', { selected, count: total });

  const add = (files: File[], from?: SlotRef): void => {
    setNotAdded(handleFilesAdd(files, from));
  };

  const handlePicked = (event: React.ChangeEvent<HTMLInputElement>): void => {
    const files = Array.from(event.target.files ?? []);
    // Otherwise choosing the same photographs again fires no change event.
    event.target.value = '';
    if (files.length > 0) add(files);
  };

  // A dialog the section opened, the photograph's preview, is drawn outside
  // the section, but React still passes its drag events here. Files dropped
  // there are not the theme's; the window refuses them.
  const fromSection = (event: React.DragEvent<HTMLElement>): boolean =>
    event.currentTarget.contains(event.target as Node);

  // Over a tile, which has prevented the default, the files go to that
  // slot, so only the tile shows them landing.
  const handleDragOver = (event: React.DragEvent<HTMLElement>): void => {
    if (!fromSection(event) || !carriesFiles(event.dataTransfer)) return;
    if (event.defaultPrevented) {
      setDropTarget(false);
      return;
    }
    event.preventDefault();
    event.dataTransfer.dropEffect = 'copy';
    setDropTarget(true);
  };

  const handleDragLeave = (event: React.DragEvent<HTMLElement>): void => {
    if (leavesElement(event)) setDropTarget(false);
  };

  // A tile that took the drop has prevented its default; elsewhere the
  // files fill the empty slots from the first.
  const handleDrop = (event: React.DragEvent<HTMLElement>): void => {
    setDropTarget(false);
    if (event.defaultPrevented || !fromSection(event)) return;
    event.preventDefault();
    const files = droppedFiles(event.dataTransfer);
    if (files.length > 0) add(files);
  };

  // Slots run on through the theme's submissions.
  const firstSlots = theme.submissions.map(
    (_, index) =>
      1 +
      theme.submissions
        .slice(0, index)
        .reduce((sum, { images }) => sum + images.length, 0),
  );
  const submissions = theme.submissions.map((submission, index) => (
    <SubmissionField
      key={submission.meta.id}
      submission={submission}
      limits={limits}
      firstSlot={firstSlots[index] ?? 1}
      handleSubmissionChange={(payload) =>
        handleSubmissionChange(submission.meta.id, payload)
      }
      handleImageChange={(image_id, payload) =>
        handleImageChange(submission.meta.id, image_id, payload)
      }
      handleFilesDrop={(imageId, files) =>
        add(files, { submissionId: submission.meta.id, imageId })
      }
    />
  ));

  const continuous = total > maxSegments;
  return (
    <section
      className="upload-theme"
      {...(dropTarget && { 'data-drop-target': true })}
      onDragOver={handleDragOver}
      onDragLeave={handleDragLeave}
      onDrop={handleDrop}
    >
      <div className="upload-section-head">
        <h2 className="upload-section-head__title h2-mobile">
          {theme.meta.title}
        </h2>
        {total > 0 && (
          <div className="upload-theme__count">
            {/* A continuous strip is a progress bar that names the figure
                itself, so the words beside it are not read twice. */}
            <span className="body-dense" aria-hidden={continuous || undefined}>
              {count}
            </span>
            {continuous ? (
              <Strip value={selected} max={total} label={count} />
            ) : (
              total > 1 && (
                <Strip
                  segments={total}
                  filled={selected}
                  {...segmentWidth(total)}
                  decorative
                />
              )
            )}
          </div>
        )}
        <p className="upload-theme__rules mono-label">
          {photoRules(t, limits, total, isSeries)}
        </p>
        {total > 0 && (
          <div className="upload-theme__add">
            <input
              type="file"
              hidden
              multiple
              aria-label={t('upload_add_photos')}
              accept={fileType}
              onChange={handlePicked}
              ref={inputRef}
            />
            <Button
              size="dense"
              icon="plus"
              onPress={() => inputRef.current?.click()}
            >
              {t('upload_add_photos')}
            </Button>
          </div>
        )}
      </div>
      {notAdded > 0 && (
        <div className="upload-theme__message">
          <Message severity="warning" onClose={() => setNotAdded(0)}>
            {t('upload_not_added', { count: notAdded, max: total })}
          </Message>
        </div>
      )}
      {isSeries ? submissions : <ol className="upload-grid">{submissions}</ol>}
    </section>
  );
};

export default ThemeField;
