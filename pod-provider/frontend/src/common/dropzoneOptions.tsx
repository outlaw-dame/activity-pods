/**
 * Options for react-admin's ImageInput/FileInput drop zones (passed to react-dropzone).
 *
 * react-dropzone 12 opens the File System Access API picker (showOpenFilePicker)
 * when the browser has it. When that call fails with anything other than a user
 * cancel or a security error, react-dropzone swallows the error and nothing
 * happens: the drop zone looks clickable but never opens a picker. That is what
 * people hit in embedded, remote and automated browsers. A plain
 * <input type="file"> works everywhere (desktop, iOS, Android, remote browsers),
 * which is also react-dropzone's own default from version 14 on.
 */
export const IMAGE_DROPZONE_OPTIONS = Object.freeze({ useFsAccessApi: false });

/**
 * The shared options plus extra ones (an onDrop, say). The plain-input setting always wins, so
 * an extra option can never turn the File System Access API picker back on.
 */
export const withImageDropzoneOptions = <T extends object = {}>(extra: T = {} as T) =>
  Object.freeze({ ...extra, ...IMAGE_DROPZONE_OPTIONS });

/**
 * The real file input covers the whole box, invisible, so a tap lands on the input itself and the
 * browser opens its own picker. Phones (iOS Safari above all) do not reliably open a picker from a
 * script's click on a hidden input, which is what react-dropzone does by default. Drag and drop
 * still goes through react-dropzone, which handles the drop on the box around the input.
 */
export const PROFILE_PICTURE_INPUT_STYLE = Object.freeze({
  position: 'absolute',
  top: 0,
  left: 0,
  width: '100%',
  height: '100%',
  opacity: 0,
  cursor: 'pointer',
  fontSize: 0
});
