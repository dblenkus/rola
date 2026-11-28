import React from 'react';

import { useTranslation } from 'react-i18next';

import DateField from '../../../../shared/ui/DateField';
import TextField, { type InputChange } from '../../../../shared/ui/TextField';

import { AuthorModel, DateChange } from '../../models';
import AutocompleteField from '../AutocompleteInput';

interface AuthorFieldProps {
  author: AuthorModel;
  showDateOfBirth: boolean;
  showClub: boolean;
  requiredClub: boolean;
  showSchool: boolean;
  requiredSchool: boolean;
  handleAUthorChange: (payload: InputChange | DateChange) => void;
}

// The entrant's details in rows of related fields: the name, the date of
// birth, the school and mentor, the club and distinction. A row's fields
// stand side by side from tablet width and one under another on phones.
const AuthorField: React.FC<AuthorFieldProps> = ({
  author,
  showDateOfBirth,
  showClub,
  requiredClub,
  showSchool,
  requiredSchool,
  handleAUthorChange,
}) => {
  const { t } = useTranslation();

  return (
    <section className="upload-author">
      <div className="upload-section-head">
        <h2 className="upload-section-head__title h2-mobile">{t('author')}</h2>
      </div>
      <div className="upload-author__fields">
        <div className="upload-author__row">
          <TextField
            name="first_name"
            value={author.first_name}
            error={author.errors.first_name}
            label={t('first_name')}
            autoComplete="given-name"
            autoFocus
            required
            onChange={handleAUthorChange}
          />
          <TextField
            name="last_name"
            value={author.last_name}
            error={author.errors.last_name}
            label={t('last_name')}
            autoComplete="family-name"
            required
            onChange={handleAUthorChange}
          />
        </div>
        {showDateOfBirth && (
          <div className="upload-author__row">
            <DateField
              name="date_of_birth"
              label={t('date_of_birth')}
              value={author.date_of_birth}
              error={author.errors.date_of_birth}
              required
              autoComplete="bday"
              onChange={handleAUthorChange}
            />
          </div>
        )}
        {showSchool && (
          <div className="upload-author__row">
            <AutocompleteField
              name="school"
              label={t('school')}
              value={author.school ?? ''}
              error={author.errors.school}
              required={requiredSchool}
              onChange={handleAUthorChange}
            />
            <TextField
              name="mentor"
              value={author.mentor ?? ''}
              error={author.errors.mentor}
              label={t('mentor')}
              onChange={handleAUthorChange}
            />
          </div>
        )}
        {showClub && (
          <div className="upload-author__row">
            <TextField
              name="club"
              value={author.club ?? ''}
              error={author.errors.club}
              label={t('photo_club')}
              required={requiredClub}
              onChange={handleAUthorChange}
            />
            <TextField
              name="distinction"
              value={author.distinction}
              error={author.errors.distinction}
              label={t('photo_distinction')}
              onChange={handleAUthorChange}
            />
          </div>
        )}
      </div>
    </section>
  );
};

export default AuthorField;
