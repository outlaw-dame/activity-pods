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
