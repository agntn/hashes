import { createHash, pbkdf2Sync } from "node:crypto";
import { pbkdf2 } from "../src/core/hmac.ts";
import { Sha512Hasher } from "../src/core/sha2.ts";
import { derive512 } from "../src/core/pbkdf2-sha512.ts";
import { iterationKernel } from "../src/core/sha512-runtime.ts";
import { Pbkdf2 } from "../src/algorithms/pbkdf2.ts";
import { describe, expect, it, vi } from "vite-plus/test";
import { sha512Batch } from "../src/sha2.ts";
import { simd } from "../src/core/sha512-generated.ts";

function input(length: number, seed: number) {
  return Uint8Array.from({ length: length + 3 }, (_, i) => (seed + i * 31) & 255).subarray(3);
}

function reference(bytes: Uint8Array) {
  return new Uint8Array(createHash("sha512").update(bytes).digest());
}

describe("PBKDF2-HMAC-SHA512", () => {
  const a = { password: input(129, 2), salt: input(0, 0) };
  const b = { password: input(128, 3), salt: input(108, 5) };
  it("hands WASM the remaining iterations unless the caller supplied a factory", () => {
    const run = vi.spyOn(iterationKernel(true)!, "iterate");
    try {
      const expected = pbkdf2Sync(a.password, a.salt, 17, 65, "sha512").toString("hex");
      const custom = pbkdf2(() => new Sha512Hasher(), a.password, {
        salt: a.salt,
        iterations: 17,
        keyLength: 65,
      });
      expect(custom.toHex()).toBe(expected);
      expect(run).not.toHaveBeenCalled();
      const options = { iterations: 17, keyLength: 65, salt: "" };
      expect(new Pbkdf2().hash(a.password, options).digest).toBe(expected);
      expect(run.mock.calls).toEqual([[16]]);
    } finally {
      run.mockRestore();
    }
  });
  it("rejects a number even without recording", () => {
    vi.stubEnv("HASHES_RECORD", "0");
    try {
      const bad = 123 as unknown as Uint8Array;
      expect(() => new Pbkdf2().hash(bad, { salt: "", iterations: 2 })).toThrow(
        "password must be a Uint8Array",
      );
    } finally {
      vi.unstubAllEnvs();
    }
  });
  it.each([63, 64, 65, 129, 193])(
    "keeps the right %i bytes across blocks and lanes",
    (keyLength) => {
      const options = { iterations: 7, keyLength };
      for (const pair of [
        [a, b],
        [b, a],
        [a, { ...b, salt: a.salt }],
        [a, { ...a, salt: b.salt }],
      ] as const) {
        const expected = pair.map(
          ({ password, salt }) =>
            new Uint8Array(pbkdf2Sync(password, salt, options.iterations, keyLength, "sha512")),
        );
        expect(derive512(options, ...pair)).toEqual(expected);
        expect(derive512(options, pair[0])).toEqual([expected[0]]);
        expect(
          new Pbkdf2().hash(pair[0].password, { ...options, salt: pair[0].salt.toHex() }).digest,
        ).toBe(expected[0]!.toHex());
      }
      for (const pair of [false, true]) {
        const { bytes } = iterationKernel(pair)!;
        expect(bytes.subarray(0, pair ? 1664 : 1024).some(Boolean)).toBe(false);
        expect(bytes.subarray(2304, 2688).some(Boolean)).toBe(false);
      }
    },
  );
});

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
      /** A static import would reuse the unrestricted kernel. */
      const { Pbkdf2: Kdf } = await import("../src/algorithms/pbkdf2.ts");
      const password = input(257, 19);
      const options = { salt: "abcd", iterations: 3, keyLength: 65 };
      expect(new Kdf().hash(password, options).digest).toBe(
        pbkdf2Sync(password, Buffer.from("abcd", "hex"), 3, 65, "sha512").toString("hex"),
      );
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
