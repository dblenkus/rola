import React, { useState } from 'react';
import { Dialog, Heading, Modal } from 'react-aria-components';
import { useTranslation } from 'react-i18next';

import Button, { ButtonRow } from '../../../../shared/ui/Button';
import DialogOverlay from '../../../../shared/ui/DialogOverlay';

import type { ImageSize } from '../../models';
import './PhotoPreview.css';

export interface PhotoPreviewProps {
  open: boolean;
  // Names the dialog: "Photo 01".
  title: string;
  src: string;
  alt: string;
  // Measured from the shown photograph when not given, as for an entered
  // photograph.
  size: ImageSize | undefined;
  // A chosen file's name; an entered photograph's name is the server's.
  fileName?: string | undefined;
  // Called on Close, Escape and a press outside the dialog.
  onClose: () => void;
  // Called after the dialog closes, so focus is back on the slot.
  onChange: () => void;
  onRemove: () => void;
}

// A slot's photograph whole, as large as the window allows, with its pixel
// size, the chosen file's name and the slot's actions. Focus moves into the dialog and
// returns to the slot when it closes.
const PhotoPreview: React.FC<PhotoPreviewProps> = ({
  open,
  title,
  src,
  alt,
  size,
  fileName,
  onClose,
  onChange,
  onRemove,
}) => {
  const { t } = useTranslation();
  const [measured, setMeasured] = useState<{
    src: string;
    size: ImageSize;
  } | null>(null);
  const shownSize = size ?? (measured?.src === src ? measured.size : undefined);

  const handleLoad = (event: React.SyntheticEvent<HTMLImageElement>): void => {
    const { naturalWidth: width, naturalHeight: height } = event.currentTarget;
    if (width > 0 && height > 0) {
      setMeasured({ src, size: { width, height } });
    }
  };

  // The file picker opens from the press, which browsers require.
  const handleChange = (): void => {
    onClose();
    onChange();
  };

  const handleRemove = (): void => {
    onClose();
    onRemove();
  };

  return (
    <DialogOverlay open={open} onClose={onClose}>
      <Modal className="upload-preview">
        <Dialog className="upload-preview__panel">
          <Heading slot="title" className="upload-preview__title h4">
            {title}
          </Heading>
          <div className="upload-preview__well">
            <img
              className="upload-preview__photo"
              src={src}
              alt={alt}
              onLoad={handleLoad}
            />
          </div>
          {(shownSize !== undefined || fileName !== undefined) && (
            <p className="upload-preview__tech mono-label">
              {shownSize && (
                <span>
                  {t('upload_pixel_size', {
                    width: shownSize.width,
                    height: shownSize.height,
                  })}
                </span>
              )}
              {fileName !== undefined && (
                <span className="upload-preview__name">{fileName}</span>
              )}
            </p>
          )}
          <ButtonRow>
            <Button onPress={handleChange}>{t('change')}</Button>
            <Button variant="quiet" onPress={handleRemove}>
              {t('remove')}
            </Button>
            <Button variant="quiet" onPress={onClose}>
              {t('ui_close')}
            </Button>
          </ButtonRow>
        </Dialog>
      </Modal>
    </DialogOverlay>
  );
};

export default PhotoPreview;
