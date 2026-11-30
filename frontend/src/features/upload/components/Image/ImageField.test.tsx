import { useState } from 'react';
import {
  fireEvent,
  render,
  screen,
  waitFor,
  within,
} from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import '../../../../app/i18n/config';
import type { ImageModel } from '../../models';
import ImageField from './ImageField';

const empty: ImageModel = {
  meta: { id: 1, isChanged: false, isNew: true },
  file: undefined,
  url: '',
  errors: { hasError: false, file: null },
};

// Keeps the selection as the upload store does, with the size the read
// would measure.
function Field({
  slot,
  initial = empty,
}: {
  slot?: number;
  initial?: ImageModel;
}) {
  const [image, setImage] = useState(initial);
  return (
    <ImageField
      image={image}
      {...(slot === undefined ? {} : { slot })}
      handleImageChange={({ file }) =>
        // A choice replaces or removes an entered photograph.
        setImage({
          meta: image.meta,
          errors: image.errors,
          file,
          url: file ? `blob:${file.name}` : '',
          size: file ? { width: 2000, height: 3000 } : undefined,
        })
      }
    />
  );
}

const photograph = (name: string) =>
  new File(['jpeg'], name, { type: 'image/jpeg' });

async function selected(slot = 1) {
  const user = userEvent.setup();
  render(<Field slot={slot} />);
  await user.upload(
    screen.getByLabelText('Select photograph'),
    photograph('tower.jpg'),
  );
  return user;
}

describe('photograph field', () => {
  it('lets a removed photograph be selected again', async () => {
    const user = userEvent.setup();
    render(<Field />);
    const input = screen.getByLabelText<HTMLInputElement>('Select photograph');
    expect(input).toHaveAttribute('accept', 'image/jpeg');

    const photo = new File(['jpeg'], 'photo.jpg', { type: 'image/jpeg' });
    await user.upload(input, photo);
    await user.click(
      screen.getByRole('button', { name: 'Selected photograph' }),
    );
    await user.click(
      within(screen.getByRole('dialog')).getByRole('button', {
        name: 'Remove',
      }),
    );
    expect(input.value).toBe('');
    expect(
      screen.queryByRole('img', { name: 'Selected photograph' }),
    ).not.toBeInTheDocument();
  });

  it('keeps no file in its input, so any file can be chosen again', async () => {
    const user = userEvent.setup();
    render(<Field />);
    const input = screen.getByLabelText<HTMLInputElement>('Select photograph');

    await user.upload(input, photograph('tower.jpg'));
    expect(
      screen.getByRole('button', { name: 'Selected photograph' }),
    ).toBeInTheDocument();
    expect(input.value).toBe('');
  });

  it('shows an empty tile that opens the file picker', async () => {
    const user = userEvent.setup();
    render(<Field slot={3} />);
    const input = screen.getByLabelText<HTMLInputElement>('Select photograph');
    const picker = vi.spyOn(input, 'click');

    await user.click(screen.getByRole('button', { name: 'Add photo 03' }));
    expect(picker).toHaveBeenCalledOnce();
    expect(
      screen.queryByRole('button', { name: 'Change' }),
    ).not.toBeInTheDocument();
  });

  it('shows a photograph being read as loading, and waits for it', async () => {
    const user = userEvent.setup();
    const click = vi.spyOn(HTMLInputElement.prototype, 'click');
    render(<Field slot={1} initial={{ ...empty, reading: true }} />);
    const tile = screen.getByRole('button', { name: 'Loading photo 01' });

    await user.click(tile);
    expect(click).not.toHaveBeenCalled();
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
    click.mockRestore();
  });

  it('shows the selected photograph in its tile', async () => {
    const user = userEvent.setup();
    render(<Field slot={1} />);
    await user.upload(
      screen.getByLabelText('Select photograph'),
      photograph('tower.jpg'),
    );
    const tile = screen.getByRole('button', { name: 'Photo 01, portrait' });
    expect(
      within(tile).getByRole('img', { name: 'Photo 01, portrait' }),
    ).toHaveAttribute('src', 'blob:tower.jpg');
    // A sound photograph's actions are in its preview, not on the card.
    expect(
      screen.queryByRole('button', { name: 'Change' }),
    ).not.toBeInTheDocument();
    expect(
      screen.queryByRole('button', { name: 'Remove' }),
    ).not.toBeInTheDocument();

    await user.click(tile);
    await user.click(
      within(screen.getByRole('dialog')).getByRole('button', {
        name: 'Remove',
      }),
    );
    expect(
      screen.getByRole('button', { name: 'Add photo 01' }),
    ).toBeInTheDocument();
    expect(
      screen.queryByRole('img', { name: 'Photo 01, portrait' }),
    ).not.toBeInTheDocument();
  });

  it('describes the action that fixes a file problem', () => {
    const problem = { hasError: true, file: 'Please select an image.' };
    const { unmount } = render(
      <Field slot={1} initial={{ ...empty, errors: problem }} />,
    );
    expect(
      screen.getByRole('button', {
        name: 'Add photo 01',
        description: 'Please select an image.',
      }),
    ).toBeInTheDocument();
    unmount();

    render(
      <Field
        slot={1}
        initial={{
          ...empty,
          file: photograph('small.jpg'),
          url: 'blob:small.jpg',
          size: { width: 1600, height: 1067 },
          errors: { hasError: true, file: 'Long edge is too short.' },
        }}
      />,
    );
    expect(
      screen.getByRole('button', {
        name: 'Change',
        description: 'Long edge is too short.',
      }),
    ).toBeInTheDocument();
    // The tile that opens the photograph says what is wrong with it too.
    expect(
      screen.getByRole('button', {
        name: 'Photo 01, landscape',
        description: 'Long edge is too short.',
      }),
    ).toBeInTheDocument();
  });
});

describe('photograph preview', () => {
  it('opens from the tile with the photograph, its size and file name', async () => {
    const user = await selected();
    await user.click(
      screen.getByRole('button', { name: 'Photo 01, portrait' }),
    );

    const dialog = screen.getByRole('dialog', { name: 'Photo 01' });
    expect(
      within(dialog).getByRole('img', { name: 'Photo 01, portrait' }),
    ).toHaveAttribute('src', 'blob:tower.jpg');
    expect(within(dialog).getByText('2000 × 3000 px')).toBeInTheDocument();
    expect(within(dialog).getByText('tower.jpg')).toBeInTheDocument();
  });

  it('closes on Close and on Escape, returning focus to the tile', async () => {
    const user = await selected();
    const tile = screen.getByRole('button', { name: 'Photo 01, portrait' });

    await user.click(tile);
    await user.click(
      within(screen.getByRole('dialog')).getByRole('button', { name: 'Close' }),
    );
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
    await waitFor(() => expect(tile).toHaveFocus());

    await user.click(tile);
    await user.keyboard('{Escape}');
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
    await waitFor(() => expect(tile).toHaveFocus());
  });

  it('opens the slot’s file picker on Change', async () => {
    const user = await selected();
    const picker = vi.spyOn(
      screen.getByLabelText<HTMLInputElement>('Select photograph'),
      'click',
    );
    await user.click(
      screen.getByRole('button', { name: 'Photo 01, portrait' }),
    );
    await user.click(
      within(screen.getByRole('dialog')).getByRole('button', {
        name: 'Change',
      }),
    );

    expect(picker).toHaveBeenCalledOnce();
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
  });

  it('removes the photograph on Remove and closes', async () => {
    const user = await selected();
    const tile = screen.getByRole('button', { name: 'Photo 01, portrait' });
    await user.click(tile);
    await user.click(
      within(screen.getByRole('dialog')).getByRole('button', {
        name: 'Remove',
      }),
    );

    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
    expect(tile).toHaveAccessibleName('Add photo 01');
    expect(
      screen.getByLabelText<HTMLInputElement>('Select photograph').value,
    ).toBe('');
    await waitFor(() => expect(tile).toHaveFocus());
  });
});

describe('entered photograph', () => {
  const entered: ImageModel = {
    ...empty,
    stored: {
      id: 21,
      url: 'https://media.example/21.jpg',
      thumbnail: 'https://media.example/21-thumbnail.jpg',
    },
  };

  it('shows its thumbnail on the tile with the check mark', () => {
    render(
      <ImageField
        image={entered}
        slot={1}
        complete
        handleImageChange={vi.fn()}
      />,
    );
    const tile = screen.getByRole('button', { name: 'Photo 01' });
    expect(within(tile).getByRole('img', { name: 'Photo 01' })).toHaveAttribute(
      'src',
      'https://media.example/21-thumbnail.jpg',
    );
    expect(screen.getByRole('img', { name: 'OK' })).toBeInTheDocument();
  });

  it('shows the photograph on a tile without a thumbnail', () => {
    render(
      <ImageField
        image={{
          ...entered,
          stored: {
            id: 21,
            url: 'https://media.example/21.jpg',
            thumbnail: null,
          },
        }}
        slot={1}
        handleImageChange={vi.fn()}
      />,
    );
    expect(screen.getByRole('img', { name: 'Photo 01' })).toHaveAttribute(
      'src',
      'https://media.example/21.jpg',
    );
  });

  it('previews the photograph with its measured size and no file name', async () => {
    const user = userEvent.setup();
    render(<Field slot={1} initial={entered} />);
    await user.click(screen.getByRole('button', { name: 'Photo 01' }));

    const dialog = screen.getByRole('dialog', { name: 'Photo 01' });
    const photo = within(dialog).getByRole('img', { name: 'Photo 01' });
    expect(photo).toHaveAttribute('src', 'https://media.example/21.jpg');
    expect(within(dialog).queryByText(/px$/)).not.toBeInTheDocument();
    // jsdom loads no images; the browser sets the decoded size before load.
    Object.defineProperty(photo, 'naturalWidth', { value: 3000 });
    Object.defineProperty(photo, 'naturalHeight', { value: 2000 });
    fireEvent.load(photo);
    expect(within(dialog).getByText('3000 × 2000 px')).toBeInTheDocument();
    expect(within(dialog).queryByText(/21\.jpg/)).not.toBeInTheDocument();
  });

  it('empties the slot on Remove', async () => {
    const user = userEvent.setup();
    render(<Field slot={1} initial={entered} />);
    const tile = screen.getByRole('button', { name: 'Photo 01' });
    await user.click(tile);
    await user.click(
      within(screen.getByRole('dialog')).getByRole('button', {
        name: 'Remove',
      }),
    );

    expect(tile).toHaveAccessibleName('Add photo 01');
    expect(screen.queryByRole('img')).not.toBeInTheDocument();
  });

  it('takes a new photograph on Change', async () => {
    const user = userEvent.setup();
    render(<Field slot={1} initial={entered} />);
    await user.upload(
      screen.getByLabelText('Select photograph'),
      photograph('tower.jpg'),
    );

    expect(
      screen.getByRole('img', { name: 'Photo 01, portrait' }),
    ).toHaveAttribute('src', 'blob:tower.jpg');
  });
});
