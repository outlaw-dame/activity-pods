const { normalizeMediaAttachment, normalizeObjectMediaAttachments } = require('../utils/media-attachments.mts');

const base = { type: 'Image', url: 'https://remote.example/a.png', mediaType: 'image/png' };

describe('attachment fields from other servers', () => {
  test('alt text loses control and bidi characters and is capped at 1,500', () => {
    const out = normalizeMediaAttachment({ ...base, name: 'cat‮\u0007 photo' });
    expect(out.name).toBe('cat photo');
    const long = normalizeMediaAttachment({ ...base, name: 'x'.repeat(3000) });
    expect(long.name).toHaveLength(1500);
  });

  test('alt text keeps line breaks', () => {
    expect(normalizeMediaAttachment({ ...base, name: 'line one\nline two' }).name).toBe('line one\nline two');
  });

  test('impossible sizes, focal points and blurhashes are dropped, other properties kept', () => {
    const out = normalizeMediaAttachment({
      ...base,
      id: 'https://remote.example/att/1',
      width: 1e308,
      height: -3,
      size: -1,
      focalPoint: [5, 0],
      blurhash: '<script>alert(1)</script>',
      duration: 'one minute',
      digestMultibase: 'not a digest'
    });
    expect(out).toEqual({ ...base, id: 'https://remote.example/att/1' });
  });

  test('valid values pass and an already clean item is returned as is', () => {
    const item = {
      ...base,
      name: 'ok',
      width: 800,
      height: 600,
      size: 9045,
      duration: 'PT3M45S',
      focalPoint: [0, 0.5],
      blurhash: 'LGF5?xYk^6#M@-5c,1J5@[or[Q6.',
      digestMultibase: 'zQmaeDPzhNL32WQZnnzB1H6QJWvvFNEHdViDB71yrxyXU1t'
    };
    expect(normalizeMediaAttachment(item)).toBe(item);
  });

  test('numeric strings for width and height become numbers; seconds are accepted as duration', () => {
    const out = normalizeMediaAttachment({ ...base, width: '640', height: '480', duration: 12.5 });
    expect(out).toMatchObject({ width: 640, height: 480, duration: 12.5 });
  });

  test('blurHash is read as blurhash and not kept twice', () => {
    const out = normalizeMediaAttachment({ ...base, blurHash: 'LGF5?xYk^6#M@-5c,1J5@[or[Q6.' });
    expect(out.blurhash).toBe('LGF5?xYk^6#M@-5c,1J5@[or[Q6.');
    expect(out).not.toHaveProperty('blurHash');
  });

  test('multi-version url arrays keep their versions but get the same checks', () => {
    const versions = [{ type: 'Link', href: 'https://remote.example/a.mp4', mediaType: 'video/mp4' }];
    const out = normalizeMediaAttachment({ type: 'Video', url: versions, name: 'clip⁦', width: -1 });
    expect(out.url).toBe(versions);
    expect(out.name).toBe('clip');
    expect(out).not.toHaveProperty('width');
  });

  test('a whole object is rewritten only when an attachment changed', () => {
    const clean = { type: 'Note', attachment: [{ ...base, name: 'ok' }] };
    expect(normalizeObjectMediaAttachments(clean)).toBe(clean);
    const dirty = { type: 'Note', attachment: [{ ...base, width: 0 }] };
    expect(normalizeObjectMediaAttachments(dirty).attachment).not.toHaveProperty('width');
  });

  test('a focal point made of objects is dropped without throwing', () => {
    // eslint-disable-next-line no-new-wrappers -- a non-primitive coordinate is the point
    for (const focalPoint of [
      [{ toString: null }, 0],
      [{ valueOf: () => 0 }, 0],
      ['0.5', 0],
      [new Number(0.5), 0]
    ]) {
      const out = normalizeMediaAttachment({ ...base, name: 'x', focalPoint });
      expect(out).not.toHaveProperty('focalPoint');
    }
  });
});
