import { describe, expect, it } from 'vitest';

import { titleFromFileName } from './fileTitle';

describe('titleFromFileName', () => {
  it.each([
    ['harbour at dawn.jpg', 'Harbour at dawn'],
    ['harbour_at_dawn.jpeg', 'Harbour at dawn'],
    ['harbour-at-dawn.jpg', 'Harbour at dawn'],
    ['Sun-kissed meadow.jpg', 'Sun-kissed meadow'],
    ['sun-kissed_meadow.jpg', 'Sun-kissed meadow'],
    ['Jesen na Bledu 2026.jpg', 'Jesen na Bledu 2026'],
    ['harbour (1).jpg', 'Harbour'],
    ['Škocjan caves.JPG', 'Škocjan caves'],
  ])('takes a title from %s', (name, title) => {
    expect(titleFromFileName(name)).toBe(title);
  });

  it.each([
    'IMG_1234.jpg',
    'IMG_E1234.JPG',
    'DSC01234.JPG',
    'DSCN0042.jpg',
    '_MG_1234.jpg',
    'P1010001.JPG',
    'PXL_20261105_123456789.PORTRAIT.jpg',
    '20261105_123456.jpg',
    'WhatsApp Image 2026-10-05 at 12.34.56.jpeg',
    'Screenshot 2026-10-05 at 12.34.56.jpg',
    'Posnetek zaslona 2026-10-05 ob 12.34.56.jpg',
    'photo (3).jpg',
    'image.jpg',
    '.jpg',
    `${'a'.repeat(101)}.jpg`,
  ])('takes no title from %s', (name) => {
    expect(titleFromFileName(name)).toBeNull();
  });
});
