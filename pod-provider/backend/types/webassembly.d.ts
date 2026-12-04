// The WebAssembly JavaScript API that Node provides as a global. TypeScript only
// declares it in its DOM library, which would also declare browser globals that
// do not exist in Node, so the parts the backend uses are declared here.
declare namespace WebAssembly {
  type BufferSource = ArrayBufferView | ArrayBuffer;

  interface ModuleExportDescriptor {
    kind: 'function' | 'global' | 'memory' | 'table' | 'tag';
    name: string;
  }

  interface ModuleImportDescriptor extends ModuleExportDescriptor {
    module: string;
  }

  // eslint-disable-next-line @typescript-eslint/no-empty-interface -- an opaque compiled module
  interface Module {}
  var Module: {
    prototype: Module;
    new (bytes: BufferSource): Module;
    customSections(moduleObject: Module, sectionName: string): ArrayBuffer[];
    exports(moduleObject: Module): ModuleExportDescriptor[];
    imports(moduleObject: Module): ModuleImportDescriptor[];
  };

  interface Memory {
    readonly buffer: ArrayBuffer;
    grow(delta: number): number;
  }

  interface Instance {
    readonly exports: Record<string, unknown>;
  }
  var Instance: {
    prototype: Instance;
    new (module: Module, importObject?: Record<string, Record<string, unknown>>): Instance;
  };

  class RuntimeError extends Error {}
  class CompileError extends Error {}
  class LinkError extends Error {}
}
