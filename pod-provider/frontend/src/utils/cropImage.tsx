/**
 * Turns the square area picked in the crop dialog into a small square image file.
 *
 * Profile pictures are shown at a few hundred pixels at most, so the crop is scaled down to
 * MAX_PROFILE_PICTURE_SIZE. That also keeps uploads small: a phone photo of several MB becomes a
 * file of tens of KB, which uploads and loads far faster.
 *
 * The output is JPEG on purpose. A profile picture goes to both networks, and an ATProto profile
 * (app.bsky.actor.profile) only takes PNG or JPEG under 1,000,000 bytes; a WebP would need the
 * media pipeline to convert it first, and is left off the ATProto profile without one. An 800 px
 * JPEG is a fraction of that limit, and every browser's canvas can encode it.
 */

export const MAX_PROFILE_PICTURE_SIZE = 800;
export const PROFILE_PICTURE_TYPE = 'image/jpeg';
const JPEG_QUALITY = 0.88;
// Behind the photo where it was zoomed out past its own edges, since JPEG has no transparency.
const FILL_COLOR = '#ffffff';

/** Output edge in pixels: the cropped area's own size, never upscaled, capped at the maximum. */
export const outputSize = (cropWidth: unknown, max = MAX_PROFILE_PICTURE_SIZE): number => {
  const size = Math.round(Number(cropWidth));
  if (!Number.isFinite(size) || size <= 0) return max;
  return Math.max(1, Math.min(size, max));
};

/** A file name that matches the new format, e.g. "IMG_1234.HEIC" -> "IMG_1234.jpg". */
export const croppedFileName = (originalName: string | null | undefined, mimeType: string = PROFILE_PICTURE_TYPE) => {
  const extensions: Record<string, string | undefined> = { 'image/webp': 'webp', 'image/png': 'png' };
  const extension = extensions[mimeType] || 'jpg';
  const base = String(originalName || 'profile-picture').replace(/\.[^./\\]*$/, '') || 'profile-picture';
  return `${base}.${extension}`;
};

const loadImage = (src: string) =>
  new Promise<HTMLImageElement>((resolve, reject) => {
    const image = new Image();
    image.decoding = 'async';
    image.onload = () => resolve(image);
    image.onerror = () => reject(new Error('image.load-failed'));
    image.src = src;
  });

const toBlob = (canvas: HTMLCanvasElement, type: string, quality: number) =>
  new Promise<Blob | null>(resolve => {
    canvas.toBlob(blob => resolve(blob), type, quality);
  });

/** An area in the image's own pixels, as react-easy-crop reports it (it can reach outside the image when zoomed out). */
export interface PixelCrop {
  x: number;
  y: number;
  width: number;
  height: number;
}

/**
 * @param imageSrc object URL of the picked file
 * @param pixelCrop the picked area
 * @param originalName the picked file's name
 */
export const cropToSquareFile = async (
  imageSrc: string,
  pixelCrop: PixelCrop,
  originalName?: string
): Promise<File> => {
  const image = await loadImage(imageSrc);
  const size = outputSize(pixelCrop.width);
  const scale = size / pixelCrop.width;

  const canvas = document.createElement('canvas');
  canvas.width = size;
  canvas.height = size;
  const context = canvas.getContext('2d');
  if (!context) throw new Error('image.canvas-unavailable');
  context.imageSmoothingEnabled = true;
  context.imageSmoothingQuality = 'high';

  // Draw the whole image shifted and scaled so the picked area lands on the canvas. Parts of the
  // area outside the photo stay as the fill; parts of the photo outside the area are clipped.
  const draw = () =>
    context.drawImage(
      image,
      -pixelCrop.x * scale,
      -pixelCrop.y * scale,
      image.naturalWidth * scale,
      image.naturalHeight * scale
    );

  context.fillStyle = FILL_COLOR;
  context.fillRect(0, 0, size, size);
  draw();
  const blob = await toBlob(canvas, PROFILE_PICTURE_TYPE, JPEG_QUALITY);
  if (!blob || blob.type !== PROFILE_PICTURE_TYPE) throw new Error('image.encode-failed');

  return new File([blob], croppedFileName(originalName, blob.type), { type: blob.type, lastModified: Date.now() });
};
