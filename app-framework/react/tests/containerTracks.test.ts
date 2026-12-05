/**
 * Run with: node --test app-framework/react/tests/containerTracks.test.ts
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { scanContainerTracks } from '../src/media/containerTracks.ts';

const fixtures = path.join(path.dirname(fileURLToPath(import.meta.url)), 'fixtures');
const blob = async (name: string) => new Blob([await readFile(path.join(fixtures, name))]);

test('counts subtitle tracks in MP4 and WebM', async () => {
  assert.deepEqual(await scanContainerTracks(await blob('subtitled.mp4'), 'mp4'), { ok: true, textTracks: 1 });
  assert.deepEqual(await scanContainerTracks(await blob('subtitled.webm'), 'matroska'), { ok: true, textTracks: 1 });
});

test('files with only audio and video have none', async () => {
  assert.deepEqual(await scanContainerTracks(await blob('gps.mp4'), 'mp4'), { ok: true, textTracks: 0 });
  assert.deepEqual(await scanContainerTracks(await blob('tagged.webm'), 'matroska'), { ok: true, textTracks: 0 });
});

test('a damaged or foreign file is reported as unreadable, not as clean', async () => {
  assert.deepEqual(await scanContainerTracks(await blob('truncated.mp4'), 'mp4'), { ok: false });
  assert.deepEqual(await scanContainerTracks(await blob('tagged.ogg'), 'matroska'), { ok: false });
  assert.deepEqual(await scanContainerTracks(new Blob([new Uint8Array(4)]), 'mp4'), { ok: false });
  const huge = new Uint8Array(16);
  new DataView(huge.buffer).setUint32(0, 1); // 64-bit size follows
  huge.set([0x6d, 0x6f, 0x6f, 0x76], 4); // moov
  new DataView(huge.buffer).setUint32(8, 0xffffffff);
  assert.deepEqual(await scanContainerTracks(new Blob([huge]), 'mp4'), { ok: false });
});
