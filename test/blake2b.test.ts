import { expect, it, vi } from "vite-plus/test";

/** Python hashlib.blake2b(bytes(i % 256 for i in range(n)), digest_size=size, person=tag). */
const vectors = [
  [0, 1, "", "2e"],
  [127, 28, "", "afa0454a4a572149b09a845baefef20384539a349933d15c281029ca"],
  [128, 32, "ZcashPoW", "ac06ee8297c3ce695b4b0651df06b9039341033c0142cd2a86bc4bb1db8ddc69"],
  [
    129,
    64,
    "0123456789abcdef",
    "7edba1ca492e2cf85ce3f06899ff3fa5c04969ad92830c109bd2b1e4372a73c7" +
      "7ecf1a1e69c3e248dc5d6c52a9aaeccaca10a9bc18951c7434b9ba922b0f82c5",
  ],
  [
    385,
    38,
    "ZcashPoW",
    "b7751253b2a7e2574a0eb26b2cffec003e0c8afb694879fb632c419ec0dec1956c34bedf3ff9",
  ],
  [385, 32, "", "acd985efb6336a99254c256f4a93f67d317ef7d3003ec0fc4ce0efefc34b1377"],
] as const;

it.each(["enabled", "absent", "blocked"])("BLAKE2b matches hashlib with WASM %s", async (mode) => {
  const native = WebAssembly;
  let attempts = 0;
  let compiled = false;
  class Module extends native.Module {
    constructor(bytes: Uint8Array<ArrayBuffer>) {
      attempts++;
      if (mode === "blocked") throw new native.CompileError();
      super(bytes);
      compiled = true;
    }
  }
  vi.resetModules();
  try {
    vi.stubGlobal(
      "WebAssembly",
      mode === "absent"
        ? undefined
        : { Module, Instance: native.Instance, CompileError: native.CompileError },
    );
    /** A static import would keep the first case's kernel. */
    const { blake2b, Blake2bHasher } = await import("../src/blake2b.ts");
    expect(attempts).toBe(0);
    for (const [length, size, tag, digest] of vectors) {
      const data = Uint8Array.from({ length }, (_, i) => i);
      const person = tag ? new TextEncoder().encode(tag) : undefined;
      expect(blake2b(data, size, person).toHex()).toBe(digest);
      for (const split of [1, 127, 128, 129]) {
        if (split > length) continue;
        const hasher = new Blake2bHasher(size, person);
        hasher.update(data.subarray(0, split)).update(data.subarray(split));
        expect(hasher.digest().toHex(), `length ${length}, split ${split}`).toBe(digest);
      }
    }
    expect(attempts).toBe(mode === "absent" ? 0 : 1);
    expect(compiled).toBe(mode === "enabled");
  } finally {
    vi.unstubAllGlobals();
    vi.resetModules();
  }
});
