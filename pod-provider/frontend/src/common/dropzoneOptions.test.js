/* global __dirname */
import fs from 'fs';
import path from 'path';
import { IMAGE_DROPZONE_OPTIONS } from './dropzoneOptions';

const SRC = path.resolve(__dirname, '..');

const sourceFiles = dir =>
  fs.readdirSync(dir, { withFileTypes: true }).flatMap(entry => {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) return sourceFiles(full);
    return /\.(jsx?|tsx?)$/.test(entry.name) && !/\.test\./.test(entry.name) ? [full] : [];
  });

// Uncommented <ImageInput ...> / <FileInput ...> opening tags.
const dropZoneTags = source =>
  source
    .replace(/\{\/\*[\s\S]*?\*\/\}/g, '')
    .replace(/\/\*[\s\S]*?\*\//g, '')
    .match(/<(ImageInput|FileInput)\b[^>]*>/g) || [];

describe('image drop zones', () => {
  it('use a plain file input instead of the File System Access API picker', () => {
    expect(IMAGE_DROPZONE_OPTIONS).toEqual({ useFsAccessApi: false });
    expect(Object.isFrozen(IMAGE_DROPZONE_OPTIONS)).toBe(true);
  });

  it('every ImageInput and FileInput passes the shared drop zone options', () => {
    const offenders = [];
    let count = 0;
    for (const file of sourceFiles(SRC)) {
      for (const tag of dropZoneTags(fs.readFileSync(file, 'utf8'))) {
        count += 1;
        if (!/options=\{IMAGE_DROPZONE_OPTIONS\}/.test(tag)) offenders.push(path.relative(SRC, file));
      }
    }
    expect(count).toBeGreaterThan(0);
    expect(offenders).toEqual([]);
  });
});
