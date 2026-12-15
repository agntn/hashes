import { createHash } from "node:crypto";
import { describe, expect, it, vi } from "vite-plus/test";
import { sha512Batch } from "../src/sha2.ts";
import { simd } from "../src/core/sha512-generated.ts";

function input(length: number, seed: number) {
  return Uint8Array.from({ length: length + 3 }, (_, i) => (seed + i * 31) & 255).subarray(3);
}

function reference(bytes: Uint8Array) {
  return new Uint8Array(createHash("sha512").update(bytes).digest());
}

describe("sha512Batch", () => {
  it("keeps each lane's length through the padding boundary", () => {
    for (const [a, b] of [
      [0, 111],
      [112, 128],
      [127, 129],
      [239, 239],
      [240, 256],
      [65536, 65537],
    ] as const) {
      const x = input(a, 1);
      const y = input(b, 27);
      const expected = [reference(x), reference(y)];
      const results = sha512Batch([x, y]);
      expect(sha512Batch([y, x])).toEqual(expected.toReversed());
      expect(results).toEqual(expected);
    }
  });

  it("keeps the order across a lone input, a pair and an odd tail", () => {
    const inputs = [0, 128, 112, 32, 111, 240].map(input);
    expect(sha512Batch([])).toEqual([]);
    expect(sha512Batch(inputs)).toEqual(inputs.map(reference));
    const repeated = input(64, 10);
    const [a, b, c] = sha512Batch([repeated, repeated, repeated]);
    a!.fill(0);
    expect([b, c]).toEqual([reference(repeated), reference(repeated)]);
  });

  it("rejects a non-byte message even in the second lane", () => {
    const single = new Uint8Array() as unknown as Uint8Array[];
    expect(() => sha512Batch(single)).toThrow("inputs must be an array");
    const invalid = "abc" as unknown as Uint8Array;
    expect(() => sha512Batch([input(3, 0), invalid])).toThrow("must be a Uint8Array");
  });

  it.each(["absent", "blocked", "scalar only"])("matches OpenSSL with WASM %s", async (mode) => {
    const native = WebAssembly;
    const rejected = new Set<string>();
    const compiled = new Set<string>();
    class Restricted extends native.Module {
      constructor(bytes: Uint8Array<ArrayBuffer>) {
        const kernel = Buffer.from(bytes).toString("base64") === simd ? "SIMD" : "scalar";
        if (mode === "blocked" || kernel === "SIMD") {
          rejected.add(kernel);
          throw new native.CompileError();
        }
        super(bytes);
        compiled.add(kernel);
      }
    }
    vi.resetModules();
    try {
      vi.stubGlobal(
        "WebAssembly",
        mode === "absent"
          ? undefined
          : {
              ...native,
              Module: Restricted,
              Instance: native.Instance,
              CompileError: native.CompileError,
            },
      );
      if (mode === "absent") expect(globalThis.WebAssembly).toBeUndefined();
      const api = await import("../src/sha2.ts");
      const messages = [111, 0, 127, 128, 256].map(input);
      expect(api.sha512Batch(messages)).toEqual(messages.map(reference));
      const x = messages[4]!;
      expect(
        new api.Sha384Hasher().update(x.subarray(0, 113)).update(x.subarray(113)).digest(),
      ).toEqual(new Uint8Array(createHash("sha384").update(x).digest()));
      if (mode !== "absent") {
        expect(rejected).toEqual(new Set(mode === "blocked" ? ["SIMD", "scalar"] : ["SIMD"]));
        expect(compiled).toEqual(new Set(mode === "blocked" ? [] : ["scalar"]));
      }
    } finally {
      vi.unstubAllGlobals();
      vi.resetModules();
    }
  });
});
