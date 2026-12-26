/* global __dirname */
import { describe, it, expect } from '@jest/globals';
import fs from 'fs';
import path from 'path';
import { IMAGE_DROPZONE_OPTIONS, withImageDropzoneOptions } from './dropzoneOptions';

const SRC = path.resolve(__dirname, '..');

const sourceFiles = (dir: string): string[] =>
  fs.readdirSync(dir, { withFileTypes: true }).flatMap(entry => {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) return sourceFiles(full);
    return /\.(jsx?|tsx?)$/.test(entry.name) && !/\.test\./.test(entry.name) ? [full] : [];
  });

// Uncommented <ImageInput ...> / <FileInput ...> opening tags.
const dropZoneTags = (source: string) =>
  source
    .replace(/\{\/\*[\s\S]*?\*\/\}/g, '')
    .replace(/\/\*[\s\S]*?\*\//g, '')
    .match(/<(ImageInput|FileInput)\b[^>]*>/g) || [];

describe('image drop zones', () => {
  it('use a plain file input instead of the File System Access API picker', () => {
    expect(IMAGE_DROPZONE_OPTIONS).toEqual({ useFsAccessApi: false });
    expect(Object.isFrozen(IMAGE_DROPZONE_OPTIONS)).toBe(true);
  });

  it('extra options keep the plain file input, even when they try to change it', () => {
    const onDrop = () => {};
    const options = withImageDropzoneOptions({ onDrop, useFsAccessApi: true });
    expect(options.useFsAccessApi).toBe(false);
    expect(options.onDrop).toBe(onDrop);
    expect(Object.isFrozen(options)).toBe(true);
  });

  it('every ImageInput and FileInput passes the shared drop zone options', () => {
    const offenders: string[] = [];
    let count = 0;
    for (const file of sourceFiles(SRC)) {
      for (const tag of dropZoneTags(fs.readFileSync(file, 'utf8'))) {
        count += 1;
        const shared = /options=\{IMAGE_DROPZONE_OPTIONS\}/.test(tag);
        // Or a local options object built with withImageDropzoneOptions(...) in the same file.
        const built =
          /options=\{dropzoneOptions\}/.test(tag) && /\bwithImageDropzoneOptions\(/.test(fs.readFileSync(file, 'utf8'));
        if (!shared && !built) offenders.push(path.relative(SRC, file));
      }
    }
    expect(count).toBeGreaterThan(0);
    expect(offenders).toEqual([]);
  });
});

describe('ProfilePictureInput', () => {
  it('keeps the real file input on top of the box so a tap opens the picker on phones', () => {
    const { PROFILE_PICTURE_INPUT_STYLE } = require('./dropzoneOptions');
    expect(PROFILE_PICTURE_INPUT_STYLE.display).toBeUndefined();
    expect(PROFILE_PICTURE_INPUT_STYLE.position).toBe('absolute');
    expect(PROFILE_PICTURE_INPUT_STYLE.width).toBe('100%');
    expect(PROFILE_PICTURE_INPUT_STYLE.height).toBe('100%');
    expect(Object.isFrozen(PROFILE_PICTURE_INPUT_STYLE)).toBe(true);
  });
});
