import type { ReactNode } from 'react';
import { ModalOverlay } from 'react-aria-components';
import './DialogOverlay.css';

interface DialogOverlayProps {
  children: ReactNode;
  open: boolean;
  // Called on Escape and on a press outside the dialog.
  onClose: () => void;
}

// The backdrop every modal dialog of the app sits on, its Modal and Dialog
// inside it.
export default function DialogOverlay({
  children,
  open,
  onClose,
}: DialogOverlayProps) {
  return (
    <ModalOverlay
      className="ui-dialog-overlay"
      isOpen={open}
      onOpenChange={(isOpen) => {
        if (!isOpen) onClose();
      }}
      isDismissable
    >
      {children}
    </ModalOverlay>
  );
}
