export type { DateChange } from '../../shared/ui/DateField';

export interface FileChange {
  file: File;
  url: string;
}

export interface ImageError {
  hasError: boolean;
  file: string | null;
}

export interface ImageMeta {
  id: number;
  isChanged: boolean;
  isNew: boolean;
}

// The pixel size of a photograph, as the browser decoded it.
export interface ImageSize {
  width: number;
  height: number;
}

// A photograph already entered, as the server stores it.
export interface StoredPhoto {
  id: number;
  url: string;
  thumbnail: string | null;
}

export interface ImageModel {
  meta: ImageMeta;
  // A photograph chosen in this form, to upload.
  file: File | undefined;
  // The preview of the chosen file; empty for a stored photograph.
  url: string;
  // The entered photograph that an edit form opens with, until the slot
  // takes another choice. A slot never holds both it and a file.
  stored?: StoredPhoto;
  errors: ImageError;
  // Measured when the photograph is read; absent until then, and for a file
  // the browser cannot decode.
  size?: ImageSize | undefined;
  // A photograph chosen for the slot is being read; the slot is taken.
  reading?: boolean;
}

export interface SubmissionError {
  hasError: boolean;
  title: string | null;
  description: string | null;
}

export interface SubmissionMeta {
  id: number;
  // The entered submission that an edit form opens with; absent for one the
  // edit adds.
  serverId?: number;
  imageNumber: number;
  isChanged: boolean;
  isNew: boolean;
  isSeries: boolean;
  titleRequired: boolean;
  descriptionRequired: boolean;
}

export interface SubmissionModel {
  meta: SubmissionMeta;
  title: string;
  description: string;
  images: ImageModel[];
  errors: SubmissionError;
}

export interface ThemeError {
  hasError: boolean;
}

export interface ThemeMeta {
  id: number;
  title: string;
}

export interface ThemeModel {
  meta: ThemeMeta;
  submissions: SubmissionModel[];
  errors: ThemeError;
}

export interface AuthorError {
  hasError: boolean;
  first_name: string | null;
  last_name: string | null;
  date_of_birth: string | null;
  school: string | null;
  mentor: string | null;
  club: string | null;
  distinction: string | null;
}

export interface AuthorModel {
  first_name: string;
  last_name: string;
  // Null while no complete date is entered.
  date_of_birth: Date | null;
  school?: string;
  mentor?: string;
  club?: string;
  distinction: string;
  errors: AuthorError;
}

export interface ContestError {
  hasError: boolean;
}

// The limits a photograph for a contest must meet, the hard limits filled in
// where the contest sets none. Sizes are in bytes, edges in pixels; a null
// minimum is none.
export interface PhotoLimits {
  maxFileSize: number;
  minLongEdge: number | null;
  maxLongEdge: number;
  minShortEdge: number | null;
}

export interface ContestMeta {
  title: string;
  description: string;
  noticeHtml: string;
  headerImage: string | null;
  // When entries close, as the API sends it.
  endDate: string;
  dateOfBirthRequired: boolean;
  clubVisible: boolean;
  clubRequired: boolean;
  schoolVisible: boolean;
  schoolRequired: boolean;
  photoLimits: PhotoLimits;
}

export interface ContestModel {
  meta: ContestMeta;
  author: AuthorModel;
  themes: ThemeModel[];
  errors: ContestError;
}
