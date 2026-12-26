/** The types the media pipeline is told for a file it reads from the pod (resolve-source). */
jest.mock('@semapps/ldp', () => ({ getDatasetFromUri: () => 'alice' }));

const { InternalMediaPipelineApiService: service } = require('../services/internal-media-pipeline-api.service.mts');

const { sniffMediaMimeType, chooseMediaMimeType } = service.methods;

const start = (text: string) => Buffer.from(text.padEnd(16, '\0'), 'latin1');
const typeOf = (header: string, text: string) => chooseMediaMimeType(header, sniffMediaMimeType(start(text)));

test.each([
  ['image/avif', '\0\0\0\x20ftypavif'],
  ['audio/mp4', '\0\0\0\x20ftypM4A '],
  ['audio/mpeg', 'ID3\x04'],
  ['audio/mpeg', '\xff\xfb\x90\x64'],
  ['audio/aac', '\xff\xf1\x50\x80'],
  ['audio/ogg', 'OggS'],
  ['audio/flac', 'fLaC'],
  ['audio/wav', 'RIFF\0\0\0\0WAVE'],
  ['audio/aiff', 'FORM\0\0\0\0AIFF']
])('%s is recognised and handed over', (type, bytes) => {
  expect(typeOf(type, bytes)).toBe(type);
  expect(typeOf('application/octet-stream', bytes)).toBe(type);
});

test('sound alone in an MP4 or WebM keeps its audio type; video stays video', () => {
  expect(typeOf('audio/mp4', '\0\0\0\x20ftypisom')).toBe('audio/mp4');
  expect(typeOf('audio/webm', '\x1a\x45\xdf\xa3')).toBe('audio/webm');
  expect(typeOf('video/webm', '\x1a\x45\xdf\xa3')).toBe('video/webm');
});

test('a type that contradicts the bytes, or is no media, is refused', () => {
  expect(typeOf('audio/mpeg', '\0\0\0\x20ftypisom')).toBeNull();
  expect(typeOf('image/jpeg', 'OggS')).toBeNull();
  expect(typeOf('text/html', '<html>')).toBeNull();
});
