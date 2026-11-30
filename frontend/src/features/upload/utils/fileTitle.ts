// The server's limit on a submission's title.
const maxTitleLength = 100;

// Words that cameras, phones and apps put in the names of their files. A name
// made only of these and of numbers says nothing about the photograph.
const generatedWords = new Set([
  'am',
  'at',
  'burst',
  'copy',
  'cover',
  'dcim',
  'dji',
  'dsc',
  'dscf',
  'dscn',
  'edit',
  'edited',
  'export',
  'fb',
  'final',
  'foto',
  'fotografija',
  'gopr',
  'hdr',
  'image',
  'img',
  'kopija',
  'lrg',
  'mg',
  'mp',
  'mvimg',
  'night',
  'ob',
  'original',
  'pano',
  'photo',
  'pic',
  'picture',
  'pm',
  'portrait',
  'posnetek',
  'pxl',
  'raw',
  'received',
  'scan',
  'screen',
  'screenshot',
  'shot',
  'signal',
  'slika',
  'untitled',
  'whatsapp',
  'zaslona',
]);

// A title from a photograph's file name, or null when the name says nothing
// about it ("IMG_1234.jpg", "WhatsApp Image 2026-10-05 at 12.34.56.jpeg").
// Underscores separate words, and hyphens too in a name without spaces
// ("harbour-at-dawn"); a copy's number, as in "harbour (1)", is left out.
export const titleFromFileName = (name: string): string | null => {
  let text = name.replace(/\.[^.]*$/, '').replace(/_/g, ' ');
  if (!/\s/.test(text)) text = text.replace(/-/g, ' ');
  text = text
    .replace(/\s*\(\d+\)$/, '')
    .replace(/\s+/g, ' ')
    .trim();
  const meaningful = text
    .toLowerCase()
    .split(/[^\p{L}\p{N}]+/u)
    .some(
      (word) =>
        word.length > 1 && !/\p{N}/u.test(word) && !generatedWords.has(word),
    );
  if (!meaningful || text.length > maxTitleLength) return null;
  return text.charAt(0).toLocaleUpperCase() + text.slice(1);
};
