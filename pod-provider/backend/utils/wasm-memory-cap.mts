/**
 * Gives a WebAssembly module's own linear memory a maximum size.
 *
 * Memory a WebAssembly module allocates lives outside the V8 heap, so a worker's
 * resourceLimits do not bound it. A module that defines its memory without a maximum
 * (wasm-bindgen output such as Oxigraph's does) can grow it to 4 GiB. Rewriting the
 * memory section's limits makes the engine itself refuse to grow past the cap: the
 * module's allocator then fails and the call traps with a WebAssembly.RuntimeError,
 * which the caller can report instead of the process running out of memory.
 *
 * Only a module that defines exactly one non-shared 32-bit memory is accepted; any
 * other layout (imported, shared or 64-bit memory, several memories) is refused, so
 * the cap can never be silently skipped.
 */

import { Buffer } from 'node:buffer';

export const PAGE_BYTES = 65536;
const MEMORY_SECTION = 5;
const IMPORT_SECTION = 2;
const MEMORY_IMPORT_KIND = 2;

type WasmBytes = Buffer | ArrayBufferView | ArrayBuffer;

interface U32Read {
  value: number;
  next: number;
}

/** Reads one byte, refusing to read past the end of the module. */
function byteAt(bytes: Buffer, position: number): number {
  const byte = bytes[position];
  if (byte === undefined) throw new Error('Truncated WebAssembly module');
  return byte;
}

function readU32(bytes: Buffer, offset: number): U32Read {
  let result = 0;
  let shift = 0;
  let position = offset;
  for (;;) {
    const byte = byteAt(bytes, position++);
    result += (byte & 0x7f) * 2 ** shift;
    if ((byte & 0x80) === 0) break;
    shift += 7;
    if (shift > 28) throw new Error('Invalid LEB128 integer in WebAssembly module');
  }
  if (result > 0xffffffff) throw new Error('Invalid LEB128 integer in WebAssembly module');
  return { value: result, next: position };
}

function writeU32(value: number): Buffer {
  const out: number[] = [];
  let rest = value;
  do {
    let byte = rest & 0x7f;
    rest = Math.floor(rest / 128);
    if (rest !== 0) byte |= 0x80;
    out.push(byte);
  } while (rest !== 0);
  return Buffer.from(out);
}

function readName(bytes: Buffer, offset: number): number {
  const { value: length, next } = readU32(bytes, offset);
  return next + length;
}

/** Throws if the import section imports a memory (its size would then be set by the importer). */
function assertNoImportedMemory(bytes: Buffer, start: number, end: number): void {
  const { value: count, next: firstImport } = readU32(bytes, start);
  let position = firstImport;
  for (let i = 0; i < count; i++) {
    position = readName(bytes, position);
    position = readName(bytes, position);
    const kind = byteAt(bytes, position++);
    if (kind === MEMORY_IMPORT_KIND)
      throw new Error('WebAssembly module imports its memory; refusing to run it uncapped');
    switch (kind) {
      case 0: // function: type index
        position = readU32(bytes, position).next;
        break;
      case 1: {
        // table: reftype, limits
        position += 1;
        const flags = byteAt(bytes, position++);
        position = readU32(bytes, position).next;
        if (flags & 1) position = readU32(bytes, position).next;
        break;
      }
      case 3: // global: valtype, mutability
        position += 2;
        break;
      case 4: // tag: attribute, type index
        position += 1;
        position = readU32(bytes, position).next;
        break;
      default:
        throw new Error(`Unknown WebAssembly import kind ${kind}`);
    }
    if (position > end) throw new Error('Truncated WebAssembly import section');
  }
}

/**
 * Returns a copy of `wasmBytes` whose single defined memory has a maximum of
 * `maxBytes` (rounded down to whole 64 KiB pages). An existing smaller maximum is kept.
 */
export function capWasmMemory(wasmBytes: WasmBytes, maxBytes: number): Buffer {
  const bytes = Buffer.from(
    ArrayBuffer.isView(wasmBytes)
      ? new Uint8Array(wasmBytes.buffer, wasmBytes.byteOffset, wasmBytes.byteLength)
      : new Uint8Array(wasmBytes)
  );
  if (!Number.isFinite(maxBytes) || maxBytes < PAGE_BYTES)
    throw new Error('WebAssembly memory cap must be at least 64 KiB');
  const maxPages = Math.floor(maxBytes / PAGE_BYTES);
  if (bytes.length < 8 || bytes.readUInt32LE(0) !== 0x6d736100 || bytes.readUInt32LE(4) !== 1) {
    throw new Error('Not a WebAssembly 1.0 binary module');
  }

  const parts: Buffer[] = [bytes.subarray(0, 8)];
  let position = 8;
  let memories = 0;
  while (position < bytes.length) {
    const id = byteAt(bytes, position);
    const { value: size, next: contentStart } = readU32(bytes, position + 1);
    const contentEnd = contentStart + size;
    if (contentEnd > bytes.length) throw new Error('Truncated WebAssembly section');

    if (id === IMPORT_SECTION) assertNoImportedMemory(bytes, contentStart, contentEnd);

    if (id === MEMORY_SECTION) {
      const { value: count, next: limitsStart } = readU32(bytes, contentStart);
      if (count !== 1) throw new Error(`WebAssembly module defines ${count} memories; expected exactly one`);
      const flags = byteAt(bytes, limitsStart);
      if (flags !== 0 && flags !== 1) {
        throw new Error(`WebAssembly memory with limits flags ${flags} (shared or 64-bit) is not supported`);
      }
      const { value: minPages, next: afterMin } = readU32(bytes, limitsStart + 1);
      let currentMax = Infinity;
      let afterLimits = afterMin;
      if (flags === 1) {
        const parsed = readU32(bytes, afterMin);
        currentMax = parsed.value;
        afterLimits = parsed.next;
      }
      if (afterLimits !== contentEnd) throw new Error('Unexpected data in WebAssembly memory section');
      if (minPages > maxPages) {
        throw new Error(`WebAssembly module needs ${minPages} pages of memory at start; the cap is ${maxPages}`);
      }
      const content = Buffer.concat([
        writeU32(1),
        Buffer.from([1]),
        writeU32(minPages),
        writeU32(Math.min(currentMax, maxPages))
      ]);
      parts.push(Buffer.from([MEMORY_SECTION]), writeU32(content.length), content);
      memories += 1;
    } else {
      parts.push(bytes.subarray(position, contentEnd));
    }
    position = contentEnd;
  }
  if (memories !== 1) throw new Error('WebAssembly module defines no memory of its own; refusing to run it uncapped');
  return Buffer.concat(parts);
}

/**
 * Runs `load` (which must create exactly one WebAssembly.Module, such as require('oxigraph'))
 * with that module's memory capped. Fails closed if no module, or more than one, was created.
 */
export function loadWithCappedWasmMemory<T>(load: () => T, maxBytes: number): T {
  const NativeModule = WebAssembly.Module;
  let created = 0;
  function CappedModule(bytes: WasmBytes, ...rest: unknown[]): WebAssembly.Module {
    created += 1;
    return Reflect.construct(NativeModule, [capWasmMemory(bytes, maxBytes), ...rest]);
  }
  CappedModule.prototype = NativeModule.prototype;
  Object.assign(CappedModule, NativeModule);
  WebAssembly.Module = CappedModule as unknown as typeof WebAssembly.Module;
  let loaded: T;
  try {
    loaded = load();
  } finally {
    WebAssembly.Module = NativeModule;
  }
  if (created !== 1) {
    throw new Error(`Expected the library to compile one WebAssembly module with capped memory, saw ${created}`);
  }
  return loaded;
}
