/**
 * Removes location, device and other descriptive metadata from a video or
 * audio file in the browser, before it is uploaded to a pod.
 *
 * The pod keeps the uploaded file as the owner's original, so a phone video's
 * GPS position would otherwise be stored there. The media pipeline strips it
 * again from every copy it publishes; this keeps it off the pod as well.
 *
 * Nothing is re-encoded: encoded packets are copied into a fresh container
 * with Mediabunny (pure TypeScript, MPL-2.0), so quality and size are
 * unchanged. Rotation is kept. When the file can't be copied that way (a
 * codec the container can't hold, MP3's gapless padding, a damaged file, a
 * very large file), the original is returned untouched and the server still
 * strips its copies. Mediabunny is loaded only when a video or audio file is
 * prepared, so apps that never call this pay nothing.
 */

export interface PreparedMedia {
  /** The file to upload: the cleaned copy, or the original when it could not be cleaned. */
  file: File;
  /** True when `file` is a cleaned copy. */
  cleaned: boolean;
  /** Why the original was kept, when it was. */
  reason?: 'not-video-or-audio' | 'too-large' | 'unsupported-container' | 'not-copyable' | 'unreadable';
  /** Read from the file while preparing it, for client-side limits. */
  durationSeconds?: number;
  width?: number;
  height?: number;
}

export interface PrepareMediaOptions {
  /** Above this size the file is not processed in memory (default 512 MiB). */
  maxBytes?: number;
}

const DEFAULT_MAX_BYTES = 512 * 1024 * 1024;

export async function prepareMediaUpload(file: File, options: PrepareMediaOptions = {}): Promise<PreparedMedia> {
  if (!/^(video|audio)\//.test(file.type)) return { file, cleaned: false, reason: 'not-video-or-audio' };
  if (file.size > (options.maxBytes ?? DEFAULT_MAX_BYTES)) return { file, cleaned: false, reason: 'too-large' };

  const mb = await import('mediabunny');
  const input = new mb.Input({ source: new mb.BlobSource(file), formats: mb.ALL_FORMATS });
  try {
    let format;
    try {
      format = await input.getFormat();
    } catch {
      return { file, cleaned: false, reason: 'unreadable' };
    }

    const facts = await readFacts(input);
    // Containers that can take the packets back unchanged. MP3 is left out:
    // copying it drops the encoder delay (measured), so playback would shift.
    let output;
    let extension: string;
    let container: 'mp4' | 'webm' | 'ogg';
    if (format === mb.MP4 || format === mb.QTFF) {
      output = new mb.Output({ format: new mb.Mp4OutputFormat({ fastStart: 'in-memory' }), target: new mb.BufferTarget() });
      extension = 'mp4';
      container = 'mp4';
    } else if (format === mb.WEBM || format === mb.MATROSKA) {
      output = new mb.Output({ format: new mb.WebMOutputFormat(), target: new mb.BufferTarget() });
      extension = 'webm';
      container = 'webm';
    } else if (format === mb.OGG) {
      output = new mb.Output({ format: new mb.OggOutputFormat(), target: new mb.BufferTarget() });
      extension = 'ogg';
      container = 'ogg';
    } else {
      return { file, cleaned: false, reason: 'unsupported-container', ...facts };
    }

    const conversion = await mb.Conversion.init({
      input,
      output,
      // No descriptive tags at all: title, artist, location, device, dates.
      tags: {},
      // Copy only. A track that would need re-encoding means we keep the original.
      copy: { mode: 'forced' },
      showWarnings: false
    });
    if (!conversion.isValid || conversion.discardedTracks.length > 0) {
      return { file, cleaned: false, reason: 'not-copyable', ...facts };
    }
    await conversion.execute();
    const buffer = output.target.buffer;
    if (!buffer || buffer.byteLength === 0) return { file, cleaned: false, reason: 'not-copyable', ...facts };

    const kind = facts.width ? 'video' : 'audio';
    const type = container === 'ogg' ? 'audio/ogg' : `${kind}/${container}`;
    const name = file.name.replace(/\.[^./\\]*$/, '') + `.${extension}`;
    return { file: new File([buffer], name, { type }), cleaned: true, ...facts };
  } catch {
    return { file, cleaned: false, reason: 'unreadable' };
  } finally {
    input.dispose?.();
  }
}

async function readFacts(input: import('mediabunny').Input): Promise<Pick<PreparedMedia, 'durationSeconds' | 'width' | 'height'>> {
  const facts: Pick<PreparedMedia, 'durationSeconds' | 'width' | 'height'> = {};
  try {
    const duration = await input.computeDuration();
    // A truncated file can report 0: leave it unknown rather than pass a limit by mistake.
    if (Number.isFinite(duration) && duration > 0) facts.durationSeconds = duration;
    const video = await input.getPrimaryVideoTrack();
    if (video) {
      facts.width = await video.getDisplayWidth();
      facts.height = await video.getDisplayHeight();
    }
  } catch {
    // facts are optional
  }
  return facts;
}
