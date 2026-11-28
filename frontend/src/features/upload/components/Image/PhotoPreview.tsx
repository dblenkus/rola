import React from 'react';
import { Dialog, Heading, Modal, ModalOverlay } from 'react-aria-components';
import { useTranslation } from 'react-i18next';

import Button, { ButtonRow } from '../../../../shared/ui/Button';

import type { ImageSize } from '../../models';
import './PhotoPreview.css';

export interface PhotoPreviewProps {
  open: boolean;
  // Names the dialog: "Photo 01".
  title: string;
  src: string;
  alt: string;
  size: ImageSize | undefined;
  fileName: string;
  // Called on Close, Escape and a press outside the dialog.
  onClose: () => void;
  // Called after the dialog closes, so focus is back on the slot.
  onChange: () => void;
  onRemove: () => void;
}

// A slot's photograph whole, as large as the window allows, with its pixel
// size and file name and the slot's actions. Focus moves into the dialog and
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
    <ModalOverlay
      className="upload-preview-overlay"
      isOpen={open}
      onOpenChange={(isOpen) => {
        if (!isOpen) onClose();
      }}
      isDismissable
    >
      <Modal className="upload-preview">
        <Dialog className="upload-preview__panel">
          <Heading slot="title" className="upload-preview__title h4">
            {title}
          </Heading>
          <div className="upload-preview__well">
            <img className="upload-preview__photo" src={src} alt={alt} />
          </div>
          <p className="upload-preview__tech mono-label">
            {size && (
              <span>
                {t('upload_pixel_size', {
                  width: size.width,
                  height: size.height,
                })}
              </span>
            )}
            <span className="upload-preview__name">{fileName}</span>
          </p>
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
    </ModalOverlay>
  );
};

export default PhotoPreview;
