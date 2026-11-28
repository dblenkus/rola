import type React from 'react';

// Whether a drag carries files, as opposed to text or a link.
export const carriesFiles = (dataTransfer: DataTransfer): boolean =>
  dataTransfer.types.includes('Files');

// The dropped files, all of them: a file that is not a JPEG gets the same
// error from validation as when chosen in the file picker, rather than
// vanishing without a word.
export const droppedFiles = (dataTransfer: DataTransfer): File[] =>
  Array.from(dataTransfer.files);

// Whether a drag leaves the element for one outside it, rather than for one
// of its children.
export const leavesElement = (event: React.DragEvent<HTMLElement>): boolean =>
  !(event.relatedTarget instanceof Node) ||
  !event.currentTarget.contains(event.relatedTarget);
