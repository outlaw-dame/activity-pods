import { describe, it, expect, jest, beforeEach, afterEach } from '@jest/globals';
import { fitZoom } from '../common/inputs/ProfilePictureCropDialog';
import {
  MAX_PROFILE_PICTURE_SIZE,
  PROFILE_PICTURE_TYPE,
  cropToSquareFile,
  croppedFileName,
  outputSize
} from './cropImage';

describe('outputSize', () => {
  it('keeps small crops at their own size and caps large ones', () => {
    expect(outputSize(300)).toBe(300);
    expect(outputSize(300.4)).toBe(300);
    expect(outputSize(4000)).toBe(MAX_PROFILE_PICTURE_SIZE);
  });

  it('falls back to the maximum for a missing or broken width', () => {
    expect(outputSize(undefined)).toBe(MAX_PROFILE_PICTURE_SIZE);
    expect(outputSize(NaN)).toBe(MAX_PROFILE_PICTURE_SIZE);
    expect(outputSize(-5)).toBe(MAX_PROFILE_PICTURE_SIZE);
  });
});

describe('croppedFileName', () => {
  it('swaps the extension for the new format', () => {
    expect(croppedFileName('IMG_1234.HEIC')).toBe('IMG_1234.jpg');
    expect(croppedFileName('IMG_1234.HEIC', 'image/webp')).toBe('IMG_1234.webp');
    expect(croppedFileName('me.photo.png', 'image/jpeg')).toBe('me.photo.jpg');
    expect(croppedFileName('', 'image/webp')).toBe('profile-picture.webp');
    expect(croppedFileName(undefined, 'image/png')).toBe('profile-picture.png');
  });
});

describe('fitZoom', () => {
  it('is the short side over the long side', () => {
    expect(fitZoom(4000, 3000)).toBeCloseTo(0.75);
    expect(fitZoom(1080, 1920)).toBeCloseTo(0.5625);
    expect(fitZoom(500, 500)).toBe(1);
  });

  it('is 1 when the size is unknown', () => {
    expect(fitZoom(0, 100)).toBe(1);
    // Before the photo has loaded, its size is not known yet.
    const unknownSize = undefined as unknown as number;
    expect(fitZoom(unknownSize, unknownSize)).toBe(1);
  });
});

describe('cropToSquareFile', () => {
  const OriginalImage = global.Image;
  let drawn: unknown[][];
  let fills: number;
  let canvasSize: number;
  let encodeAs: (type: string) => string;

  beforeEach(() => {
    drawn = [];
    fills = 0;
    canvasSize = 0;
    // Stands in for the browser's Image: it loads at once, at a 4000 x 3000 size.
    global.Image = class {
      naturalWidth: number;
      naturalHeight: number;
      _src?: string;
      onload?: () => void;
      constructor() {
        this.naturalWidth = 4000;
        this.naturalHeight = 3000;
      }
      set src(value: string) {
        this._src = value;
        setTimeout(() => this.onload && this.onload(), 0);
      }
    } as unknown as typeof Image;
    jest.spyOn(document, 'createElement').mockImplementation((tag: string) => {
      if (tag !== 'canvas') throw new Error(`unexpected ${tag}`);
      const context = {
        drawImage: (...args: unknown[]) => drawn.push(args),
        fillRect: () => {
          fills += 1;
        }
      };
      // Only the parts of a canvas cropToSquareFile uses.
      const canvas = {
        set width(value: number) {
          canvasSize = value;
        },
        height: 0,
        getContext: () => context,
        toBlob: (callback: BlobCallback, type: string) => callback(new Blob(['x'], { type: encodeAs(type) }))
      };
      return canvas as unknown as HTMLCanvasElement;
    });
  });

  afterEach(() => {
    global.Image = OriginalImage;
    jest.restoreAllMocks();
  });

  it('scales the picked area down to a small JPEG on a white background', async () => {
    encodeAs = type => type;
    const file = await cropToSquareFile('blob:photo', { x: 500, y: 0, width: 3000, height: 3000 }, 'IMG_1.HEIC');
    expect(file.type).toBe(PROFILE_PICTURE_TYPE);
    expect(PROFILE_PICTURE_TYPE).toBe('image/jpeg');
    expect(file.name).toBe('IMG_1.jpg');
    expect(fills).toBe(1);
    const scale = MAX_PROFILE_PICTURE_SIZE / 3000;
    expect(drawn).toHaveLength(1);
    const [[, dx, dy, dw, dh]] = drawn;
    expect(dx).toBeCloseTo(-500 * scale);
    expect(dy).toBeCloseTo(0);
    expect(dw).toBeCloseTo(4000 * scale);
    expect(dh).toBeCloseTo(3000 * scale);
  });

  it('keeps crops smaller than the maximum at their own size', async () => {
    encodeAs = type => type;
    await cropToSquareFile('blob:photo', { x: 0, y: 0, width: 400, height: 400 }, 'small.png');
    expect(canvasSize).toBe(400);
  });

  it('fails instead of uploading something other than JPEG', async () => {
    encodeAs = () => 'image/png';
    await expect(cropToSquareFile('blob:photo', { x: 0, y: 0, width: 400, height: 400 }, 'a.png')).rejects.toThrow(
      'image.encode-failed'
    );
  });
});
