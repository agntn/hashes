import { createHash } from "node:crypto";
import { expect, it, vi } from "vite-plus/test";

/** XKCP, KeccakF-1600-IntermediateValues.txt, first permutation of the all-zero state. */
const zero =
  "e7dde140798f25f18a47c033f9ccd584eea95aa61e2698d54d49806f304715bd" +
  "57d05362054e288bd46f8e7f2da497ffc44746a4a0e5fe90762e19d60cda5b8c" +
  "9c05191bf7a630ad64fc8fd0b75a933035d617233fa95aeb0321710d26e6a6a9" +
  "5f55cfdb167ca58126c84703cd31b8439f56a5111a2ff20161aed9215a63e505" +
  "f270c98cf2febe641166c47b95703661cb0ed04f555a7cb8c832cf1c8ae83e8c" +
  "14263aae22790c94e409c5a224f94118c26504e72635f5163ba1307fe944f675" +
  "49a2ec5c7bfff1ea";

it.each(["enabled", "absent", "blocked"])("runs Keccak-f with WASM %s", async (mode) => {
  const native = WebAssembly;
  let attempts = 0;
  class Module extends native.Module {
    constructor(bytes: Uint8Array<ArrayBuffer>) {
      attempts++;
      if (mode === "blocked") throw new native.CompileError();
      super(bytes);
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
    /** A static import would keep the first test's choice of kernel. */
    const api = await import("../src/keccak.ts");
    expect(attempts).toBe(0);
    const state = new Uint8Array(202).subarray(1, 201);
    expect(api.keccakF1600(state)).toBe(state);
    expect(state.toHex()).toBe(zero);
    for (const [name, hash, rate, outputLength] of [
      ["keccak-256", api.keccak256, 136, 32],
      ["sha3-256", api.sha3_256, 136, 32],
      ["sha3-512", api.sha3_512, 72, 64],
      ["shake128", api.shake128, 168, 337],
      ["shake256", api.shake256, 136, 273],
    ] as const) {
      for (const length of [rate - 1, rate, rate + 1]) {
        const data = Uint8Array.from({ length }, (_, i) => i + 1);
        expect(hash(data, outputLength).toHex()).toBe(
          createHash(name, { outputLength }).update(data).digest("hex"),
        );
      }
    }
    expect(attempts).toBe(mode === "absent" ? 0 : 1);
  } finally {
    vi.unstubAllGlobals();
    vi.resetModules();
  }
});
