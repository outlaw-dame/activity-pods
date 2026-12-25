import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { dirname, join } from 'node:path';
import { capWasmMemory, loadWithCappedWasmMemory, PAGE_BYTES } from '../utils/wasm-memory-cap.mts';

// Resolves packages the way CommonJS does, from this file.
const requireFromHere = createRequire(import.meta.url);

const HEADER = [0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
const section = (id: number, content: number[]): number[] => [id, content.length, ...content];
// export "m" = memory 0
const EXPORT_MEMORY = section(7, [0x01, 0x01, 0x6d, 0x02, 0x00]);
const moduleWith = (...sections: number[][]): Buffer => Buffer.from([...HEADER, ...sections.flat()]);
const memorySection = (limits: number[]): number[] => section(5, [0x01, ...limits]);

const memoryOf = (bytes: Buffer): WebAssembly.Memory =>
  new WebAssembly.Instance(new WebAssembly.Module(bytes), {}).exports.m as WebAssembly.Memory;

describe('capWasmMemory', () => {
  test('a memory without a maximum gets the cap, and cannot grow past it', () => {
    const uncapped = moduleWith(memorySection([0x00, 0x01]), EXPORT_MEMORY);
    const capped = capWasmMemory(uncapped, 3 * PAGE_BYTES);

    const memory = memoryOf(capped);
    expect(memory.buffer.byteLength).toBe(PAGE_BYTES);
    expect(memory.grow(2)).toBe(1);
    expect(() => memory.grow(1)).toThrow(RangeError);

    // The original module would have grown.
    expect(memoryOf(uncapped).grow(10)).toBe(1);
  });

  test('a smaller existing maximum is kept; the cap rounds down to whole pages', () => {
    const memory = memoryOf(
      capWasmMemory(moduleWith(memorySection([0x01, 0x01, 0x02]), EXPORT_MEMORY), 10.5 * PAGE_BYTES)
    );
    expect(memory.grow(1)).toBe(1);
    expect(() => memory.grow(1)).toThrow(RangeError);

    const roundedDown = memoryOf(
      capWasmMemory(moduleWith(memorySection([0x00, 0x01]), EXPORT_MEMORY), 2.9 * PAGE_BYTES)
    );
    expect(roundedDown.grow(1)).toBe(1);
    expect(() => roundedDown.grow(1)).toThrow(RangeError);
  });

  test('other sections are copied unchanged', () => {
    const custom = section(0, [0x01, 0x78, 0xaa, 0xbb]);
    const capped = capWasmMemory(moduleWith(custom, memorySection([0x00, 0x01]), EXPORT_MEMORY), 4 * PAGE_BYTES);
    expect([...capped.subarray(8, 8 + custom.length)]).toEqual(custom);
    expect(WebAssembly.Module.customSections(new WebAssembly.Module(capped), 'x')).toHaveLength(1);
  });

  test('layouts the cap cannot cover are refused, never passed through', () => {
    const cap = 16 * PAGE_BYTES;
    // No memory of its own.
    expect(() => capWasmMemory(moduleWith(EXPORT_MEMORY.slice(0, 0)), cap)).toThrow(/no memory/);
    // Imported memory: import "a" "b" memory {min 1}.
    const imported = section(2, [0x01, 0x01, 0x61, 0x01, 0x62, 0x02, 0x00, 0x01]);
    expect(() => capWasmMemory(moduleWith(imported), cap)).toThrow(/imports its memory/);
    // Shared memory.
    expect(() => capWasmMemory(moduleWith(memorySection([0x03, 0x01, 0x02])), cap)).toThrow(/shared or 64-bit/);
    // Initial size above the cap.
    expect(() => capWasmMemory(moduleWith(memorySection([0x00, 0x20])), cap)).toThrow(/needs 32 pages/);
    // Not WebAssembly.
    expect(() => capWasmMemory(Buffer.from('not wasm'), cap)).toThrow(/Not a WebAssembly/);
  });

  test('Oxigraph defines its own memory with no maximum, which the cap covers', () => {
    const wasmPath = join(dirname(requireFromHere.resolve('oxigraph')), 'node_bg.wasm');
    const capped = capWasmMemory(readFileSync(wasmPath), 64 * 1024 * 1024);
    expect(() => new WebAssembly.Module(capped)).not.toThrow();
  });
});

describe('loadWithCappedWasmMemory', () => {
  test('caps the module the loader compiles and restores WebAssembly.Module', () => {
    const NativeModule = WebAssembly.Module;
    const bytes = moduleWith(memorySection([0x00, 0x01]), EXPORT_MEMORY);
    const memory = loadWithCappedWasmMemory(
      () => new WebAssembly.Instance(new WebAssembly.Module(bytes), {}).exports.m as WebAssembly.Memory,
      2 * PAGE_BYTES
    );
    expect(WebAssembly.Module).toBe(NativeModule);
    expect(memory.grow(1)).toBe(1);
    expect(() => memory.grow(1)).toThrow(RangeError);
  });

  test('fails closed when the loader compiled no module (for example, one already loaded elsewhere)', () => {
    expect(() => loadWithCappedWasmMemory(() => ({}), 2 * PAGE_BYTES)).toThrow(/saw 0/);
    expect(WebAssembly.Module.name).toBe('Module');
  });
});
