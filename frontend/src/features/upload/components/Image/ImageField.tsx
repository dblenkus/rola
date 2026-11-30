import React, { useId, useRef, useState, type ReactNode } from 'react';
import { Button as AriaButton } from 'react-aria-components';

import { useTranslation } from 'react-i18next';

import Button, { ButtonRow } from '../../../../shared/ui/Button';
import Icon from '../../../../shared/ui/Icon';

import { ImageModel, ImageSize } from '../../models';
import { hasPhoto } from '../../utils/image';
import {
  carriesFiles,
  droppedFiles,
  leavesElement,
} from '../../utils/dragFiles';
import { fileType } from '../../utils/validate';
import PhotoPreview from './PhotoPreview';
import './ImageField.css';

export interface ImageFieldProps {
  image: ImageModel;
  handleImageChange: (payload: { file: File | undefined }) => void;
  // The photograph's place in its theme, from 1; names the photograph.
  slot?: number;
  // Shows the check named "OK": the card is complete and has no problem.
  complete?: boolean;
  // The card's text fields, under the technical line.
  children?: ReactNode;
  // Called with the files dropped on the tile, the first for this slot.
  handleFilesDrop?: (files: File[]) => void;
}

// The slot as the entrant's cards write it: "01".
export const slotNumber = (slot: number): string =>
  String(slot).padStart(2, '0');

type Orientation = 'landscape' | 'portrait' | 'square';

const orientation = ({ width, height }: ImageSize): Orientation => {
  if (width > height) return 'landscape';
  if (height > width) return 'portrait';
  return 'square';
};

// One photograph slot as a card: a square tile with the photograph whole,
// then the technical line with the slot and the pixel size, the card's
// fields, and the file's problem with the actions that fix it. An empty tile
// opens the file picker, a filled one the photograph's preview, which holds
// Change and Remove. The tile stays the same element as the slot fills and
// empties, so focus stays on it. An entered photograph shows its thumbnail
// on the tile and the photograph in the preview; its pixel size is not
// stored, so only the preview, which loads the photograph, shows it.
const ImageField: React.FC<ImageFieldProps> = ({
  image,
  handleImageChange,
  slot,
  complete = false,
  children,
  handleFilesDrop,
}) => {
  const { t } = useTranslation();
  const inputRef = useRef<HTMLInputElement>(null);
  const errorId = useId();
  const [previewing, setPreviewing] = useState(false);
  const [dropTarget, setDropTarget] = useState(false);
  const { file, url, size, errors, stored, reading = false } = image;
  const problem = errors.file;
  const photographed = hasPhoto(image);
  // A chosen file's preview, or an entered photograph; empty for an empty
  // slot and for a file the browser cannot decode.
  const photoSrc = stored ? stored.url : url;
  const tileSrc = stored ? (stored.thumbnail ?? stored.url) : url;

  const pick = (): void => inputRef.current?.click();

  const handleChange = (event: React.ChangeEvent<HTMLInputElement>): void => {
    event.preventDefault();
    const chosen = event.target.files?.[0];
    // An input that kept the file would fire no change event when that file
    // is chosen again, after a removal or after a drop replaced it.
    event.target.value = '';
    if (chosen) {
      handleImageChange({ file: chosen });
    }
  };

  const handleRemove = (): void => {
    handleImageChange({ file: undefined });
  };

  const dropHandlers = handleFilesDrop && {
    onDragOver: (event: React.DragEvent<HTMLDivElement>): void => {
      if (!carriesFiles(event.dataTransfer)) return;
      event.preventDefault();
      event.dataTransfer.dropEffect = 'copy';
      setDropTarget(true);
    },
    onDragLeave: (event: React.DragEvent<HTMLDivElement>): void => {
      if (leavesElement(event)) setDropTarget(false);
    },
    // Handled here, the drop still reaches the theme, which clears its
    // drop target and leaves the files to this slot.
    onDrop: (event: React.DragEvent<HTMLDivElement>): void => {
      event.preventDefault();
      setDropTarget(false);
      const files = droppedFiles(event.dataTransfer);
      if (files.length > 0) handleFilesDrop(files);
    },
  };

  let alt = t('selected_photo');
  if (slot !== undefined && size !== undefined) {
    alt = t(`upload_photo_alt_${orientation(size)}`, {
      slot: slotNumber(slot),
    });
  } else if (slot !== undefined && stored) {
    alt = t('upload_preview_title', { slot: slotNumber(slot) });
  }

  const describedBy = problem === null ? {} : { 'aria-describedby': errorId };

  // Not drawn in the flex tile, the space keeps the words apart in its name.
  const slotLabel = slot !== undefined && (
    <>
      {' '}
      <span className="upload-card__slot mono-label">{slotNumber(slot)}</span>
    </>
  );

  // An empty slot, and a file the browser could not decode, open the picker;
  // a photograph opens its preview. A slot being read does neither until the
  // read ends.
  let tile: ReactNode;
  if (reading) {
    tile = (
      <>
        <span className="upload-card__add body-dense">
          {t('upload_reading')}
        </span>
        {slotLabel}
      </>
    );
  } else if (tileSrc) {
    tile = (
      <img
        className="upload-card__photo"
        src={tileSrc}
        alt={alt}
        loading="eager"
      />
    );
  } else if (file) {
    tile = <span className="upload-card__file mono-label">{file.name}</span>;
  } else {
    tile = (
      <>
        <Icon name="plus" size={24} />
        <span className="upload-card__add body-dense">
          {t('upload_add_photo')}
        </span>
        {slotLabel}
      </>
    );
  }

  const technical = photographed && (
    <div className="upload-card__tech mono-label">
      {slot !== undefined && (
        <span className="upload-card__tech-slot">{slotNumber(slot)}</span>
      )}
      {size && (
        <span>
          {t('upload_pixel_size', {
            width: size.width,
            height: size.height,
          })}
        </span>
      )}
      {complete && (
        <Icon
          name="check"
          size={14}
          label={t('upload_ok')}
          className="upload-card__ok"
        />
      )}
    </div>
  );

  return (
    <>
      <input
        type="file"
        hidden
        aria-label={t('select_photo')}
        accept={fileType}
        onChange={handleChange}
        ref={inputRef}
      />
      <div
        className="upload-card__drop"
        {...(dropTarget && { 'data-drop-target': true })}
        {...dropHandlers}
      >
        <AriaButton
          className={`upload-card__tile${photoSrc || reading ? '' : ' upload-card__tile--empty'}`}
          onPress={photoSrc ? () => setPreviewing(true) : pick}
          isPending={reading}
          {...(photoSrc && !reading && { 'aria-haspopup': 'dialog' as const })}
          {...describedBy}
        >
          {tile}
        </AriaButton>
      </div>
      <div className="upload-card__body">
        {technical}
        {children}
        {problem !== null && (
          // A problem with the file, not the field: the field keeps its
          // border, and the message describes the action that fixes it.
          <div className="rl-field__error" id={errorId}>
            <Icon name="alert" />
            <span>{problem}</span>
          </div>
        )}
        {/* A sound photograph is changed or removed from its preview, so
            the cards show only the photographs; one with a problem keeps
            its actions beside the message, one press from the fix. */}
        {photographed && problem !== null && (
          <ButtonRow>
            <Button
              size="dense"
              variant="quiet"
              onPress={pick}
              {...describedBy}
            >
              {t('change')}
            </Button>
            <Button size="dense" variant="quiet" onPress={handleRemove}>
              {t('remove')}
            </Button>
          </ButtonRow>
        )}
      </div>
      {photoSrc && photographed && (
        <PhotoPreview
          open={previewing}
          title={
            slot === undefined
              ? t('selected_photo')
              : t('upload_preview_title', { slot: slotNumber(slot) })
          }
          src={photoSrc}
          alt={alt}
          size={size}
          fileName={file?.name}
          onClose={() => setPreviewing(false)}
          onChange={pick}
          onRemove={handleRemove}
        />
      )}
    </>
  );
};

export default ImageField;
