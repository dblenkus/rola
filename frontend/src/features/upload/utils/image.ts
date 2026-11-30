import { ImageModel } from '../models';

// Whether the slot holds a photograph: a file chosen in this form, or one
// already entered.
export const hasPhoto = (image: ImageModel): boolean =>
  image.file !== undefined || image.stored !== undefined;

export const anyImage: (images: ImageModel[]) => boolean = (images) => {
  return images.some(hasPhoto);
};

export const countImages: (images: ImageModel[]) => number = (images) => {
  return images.filter(hasPhoto).length;
};
