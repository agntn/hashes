import { expect, it, vi } from "vite-plus/test";

/** b3sum on bytes i % 251, including both sides of a 60 KiB batch. */
const vectors = [
  [4096, "015094013f57a5277b59d8475c0501042c0b642e531b0a1c8f58d2163229e969"],
  [61439, "45a451d8818281b3457b07865eaae8fb9a3ca8924f349e65c300e77b9d08e694"],
  [61440, "8441907aa142d682200a2a2f4d1b98e8586dc1596cd4b902c11668772de7c015"],
  [61441, "cea0eb03c4b15bff711b8a0094a9317038728d398627a68bf2bcd733b065dc93"],
  [122880, "d1fd53cf4b0c3da81a2366d3075c0ee7327adb438466ea70bd2529f71b6fc5da"],
  [131072, "306baba93b1a393cbd35172837c98b0f59a41f64e1b2682ae102d8b2534b9e1c"],
  [262147, "c6afbdad8ce2e5e4652d47496f6743a4ea7209db42f580bac9532d3d637561ea"],
  [1048576, "74cb441fd087764ca9c3694da742ebe30cbeb3060a17009ca81825c7a8d10343"],
  [1048577, "2f053cd7472cf0cd2f9adaf45c1180255b91b9a865404a63671a0ee5f792ed33"],
  [4097, "9b4052b38f1c5fc8b1f9ff7ac7b27cd242487b3d890d15c96a1c25b8aa0fb995"],
] as const;

it.each(["enabled", "absent", "blocked"])("BLAKE3 matches b3sum with WASM %s", async (mode) => {
  const native = WebAssembly;
  let attempts = 0;
  let page: WebAssembly.Memory | undefined;
  class Module extends native.Module {
    constructor(bytes: Uint8Array<ArrayBuffer>) {
      attempts++;
      if (mode === "blocked") throw new native.CompileError();
      super(bytes);
    }
  }
  class Instance extends native.Instance {
    constructor(module: WebAssembly.Module) {
      super(module);
      page = this.exports.memory as WebAssembly.Memory;
    }
  }
  vi.resetModules();
  try {
    vi.stubGlobal(
      "WebAssembly",
      mode === "absent" ? undefined : { Module, Instance, CompileError: native.CompileError },
    );
    /** A static import would reuse the previous case's kernel. */
    const { blake3 } = await import("../src/algorithms/blake3.ts");
    const input = new Uint8Array(1048580).subarray(3);
    for (let i = 0; i < input.length; i++) input[i] = i % 251;
    const saved = input.slice();
    expect(blake3(input.subarray(0, 64)).toHex()).toBe(
      "4eed7141ea4a5cd4b788606bd23f46e212af9cacebacdc7d1f4c6dc7f2511b98",
    );
    expect(attempts).toBe(0);
    const results = vectors.map(([size]) => blake3(input.subarray(0, size)));
    expect(results.map((bytes) => bytes.toHex())).toEqual(vectors.map(([, digest]) => digest));
    expect(Buffer.compare(input, saved)).toBe(0);
    expect(attempts).toBe(mode === "absent" ? 0 : 1);
    if (mode === "enabled") {
      expect(page?.buffer.byteLength).toBe(65536);
      expect(new Uint8Array(page!.buffer).some(Boolean)).toBe(false);
    }
  } finally {
    vi.unstubAllGlobals();
    vi.resetModules();
  }
});
