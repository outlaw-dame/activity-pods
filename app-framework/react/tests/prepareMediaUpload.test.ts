/**
 * Run with: node --test app-framework/react/tests/prepareMediaUpload.test.ts
 * (Node 22.18+ strips the types; Mediabunny comes from the app-framework install.)
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { prepareMediaUpload } from '../src/media/prepareMediaUpload.ts';

const fixtures = path.join(path.dirname(fileURLToPath(import.meta.url)), 'fixtures');
const load = async (name: string, type: string) =>
  new File([await readFile(path.join(fixtures, name))], name, { type });
const bytesOf = async (file: File) => Buffer.from(await file.arrayBuffer());

test('a phone video loses its GPS position and title, keeps its streams and rotation', async () => {
  const original = await load('gps.mp4', 'video/mp4');
  assert.ok((await bytesOf(original)).includes('48.8584'), 'fixture carries a location');
  const prepared = await prepareMediaUpload(original);
  assert.equal(prepared.cleaned, true, prepared.reason);
  const bytes = await bytesOf(prepared.file);
  assert.ok(!bytes.includes('48.8584') && !bytes.includes('+002.2945'), 'location removed');
  assert.ok(!bytes.includes('Home video'), 'title removed');
  assert.equal(prepared.file.type, 'video/mp4');
  assert.equal(prepared.file.name, 'gps.mp4');
  // Rotated 90 degrees: displayed as 90x160.
  assert.deepEqual([prepared.width, prepared.height], [90, 160]);
  assert.ok(prepared.durationSeconds && prepared.durationSeconds > 0.9);

  const mb = await import('mediabunny');
  const open = (file: File) => new mb.Input({ source: new mb.BlobSource(file), formats: mb.ALL_FORMATS });
  const before = open(original);
  const after = open(prepared.file);
  assert.deepEqual((await after.getTracks()).map(track => track.type).sort(), ['audio', 'video']);
  const rotation = await (await before.getPrimaryVideoTrack())!.getRotation();
  assert.notEqual(rotation, 0, 'fixture is rotated');
  assert.equal(await (await after.getPrimaryVideoTrack())!.getRotation(), rotation, 'rotation kept');
  before.dispose();
  after.dispose();
});

test('WebM and Ogg lose their tags; MP3 is left for the server', async () => {
  const webm = await prepareMediaUpload(await load('tagged.webm', 'video/webm'));
  assert.equal(webm.cleaned, true, webm.reason);
  assert.ok(!(await bytesOf(webm.file)).includes('Secret title'));
  assert.equal(webm.file.type, 'video/webm');

  const ogg = await prepareMediaUpload(await load('tagged.ogg', 'audio/ogg'));
  assert.equal(ogg.cleaned, true, ogg.reason);
  assert.ok(!(await bytesOf(ogg.file)).includes('Someone Private'));

  const mp3 = await load('tagged.mp3', 'audio/mpeg');
  const kept = await prepareMediaUpload(mp3);
  assert.deepEqual([kept.cleaned, kept.reason, kept.file], [false, 'unsupported-container', mp3]);
});

test('images, damaged files and very large files are passed through untouched', async () => {
  const image = new File([new Uint8Array([0xff, 0xd8, 0xff])], 'a.jpg', { type: 'image/jpeg' });
  assert.deepEqual(await prepareMediaUpload(image), { file: image, cleaned: false, reason: 'not-video-or-audio' });

  const truncated = await load('truncated.mp4', 'video/mp4');
  const damaged = await prepareMediaUpload(truncated);
  assert.equal(damaged.cleaned, false);
  assert.equal(damaged.file, truncated);

  const big = await load('gps.mp4', 'video/mp4');
  assert.equal((await prepareMediaUpload(big, { maxBytes: 1000 })).reason, 'too-large');
});

test('files with subtitle tracks are kept as they are, since the copy would lose the captions', async () => {
  for (const [name, type] of [
    ['subtitled.mp4', 'video/mp4'],
    ['subtitled.webm', 'video/webm']
  ]) {
    const original = await load(name, type);
    const prepared = await prepareMediaUpload(original);
    assert.deepEqual([prepared.cleaned, prepared.reason], [false, 'not-copyable'], name);
    assert.equal(prepared.file, original, name);
  }
});

test('track names are removed along with the container tags', async () => {
  const original = await load('named.webm', 'video/webm');
  assert.ok((await bytesOf(original)).includes('Alice voice memo'), 'fixture names its tracks');
  const prepared = await prepareMediaUpload(original);
  assert.equal(prepared.cleaned, true, prepared.reason);
  const bytes = await bytesOf(prepared.file);
  assert.ok(!bytes.includes('Alice'), 'track names removed');

  const mb = await import('mediabunny');
  const after = new mb.Input({ source: new mb.BlobSource(prepared.file), formats: mb.ALL_FORMATS });
  for (const track of await after.getTracks()) assert.equal(await track.getName(), null);
  assert.equal((await after.getTracks()).length, 2);
  after.dispose();
});
