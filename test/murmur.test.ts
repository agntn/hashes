import { describe, expect, it } from "vite-plus/test";
import {
  create,
  HashError,
  identifyDigest,
  InvalidOptionError,
  murmur,
  type MurmurOptions,
  type MurmurParameters,
  type MurmurVariant,
} from "../src/index.ts";

/** SMHasher 07bb4de, src/main.cpp. Version 1 comes from running its MurmurHash1_test. */
const verification = [
  ["1", 4, 0x9ea7d056],
  ["2", 4, 0x27864c1e],
  ["2a", 4, 0x7fbd4396],
  ["64a", 8, 0x1f0d3804],
  ["64b", 8, 0xdd537c05],
  ["3-32", 4, 0xb0f57ee3],
  ["3-x86-128", 16, 0xb3ece62a],
  ["3-x64-128", 16, 0x6384ba69],
] as const;

/* SMHasher's VerificationTest hashes the raw little-endian output, even for integers. */
function referenceBytes(input: Uint8Array, options: Readonly<MurmurParameters>): Uint8Array {
  const bytes = murmur(input, options);
  return bytes.length === 16 ? bytes : bytes.reverse();
}

describe("MurmurHash", () => {
  it.each(verification)("matches SMHasher for %s across all tails", (variant, size, expected) => {
    const key = Uint8Array.from({ length: 257 }, (_, i) => i - 1);
    const hashes = new Uint8Array(256 * size);
    for (let i = 0; i < 256; i++) {
      hashes.set(referenceBytes(key.subarray(1, i + 1), { variant, seed: 256 - i }), i * size);
    }
    const final = referenceBytes(hashes, { variant });
    expect(new DataView(final.buffer, final.byteOffset).getUint32(0, true)).toBe(expected);
  });

  it("defaults to mmh3.hash with an unsigned result", () => {
    expect(create("murmur").hash("abc")).toMatchObject({
      digest: "b3dd93fa",
      digestLength: 4,
      options: { variant: "3-32", seed: 0 },
    });
  });

  /** Appleby's 64-bit functions take the whole seed. SMHasher's wrappers don't. */
  it.each([
    ["64a", "ae447c02eb702722"],
    ["64b", "2ce44c0cc7b9dd86"],
  ] as const)("keeps the high half of the seed for %s", (variant, expected) => {
    const options: MurmurOptions = { variant, seed: "18446744073709551615" };
    expect(create("murmur").hash("abc", options)).toMatchObject({ digest: expected, options });
    expect(murmur(Buffer.from("abc"), { variant, seed: 0xffffffffffffffffn }).toHex()).toBe(
      expected,
    );
  });

  /** mmh3.hash_bytes, with Guava's murmur3_128 as a second check at seed zero. */
  it.each([
    ["3-x86-128", 0, "d1c6cd75a506b0a2a506b0a2a506b0a2"],
    ["3-x64-128", 0, "6778ad3f3f3f96b4522dca264174a23b"],
    ["3-x64-128", 0xffffffff, "180f268085792d5a89376cd3330ef15b"],
  ] as const)("matches the lane order of %s at seed %i", (variant, seed, expected) => {
    expect(murmur(Buffer.from("abc"), { variant, seed }).toHex()).toBe(expected);
  });

  it("identifies both 64-bit variants without offering a 128-bit one", () => {
    expect(
      identifyDigest("9cc9c33498a95efb")
        .candidates.filter((entry) => entry.algorithm === "murmur")
        .map((entry) => entry.parameters),
    ).toEqual([{ variant: "64a" }, { variant: "64b" }]);
  });

  it("rejects unsafe numbers and seeds wider than the variant takes", () => {
    const input = new Uint8Array(0);
    for (const seed of [-1, 0.5, 2 ** 53, "0x10", "", 1n << 64n]) {
      expect(() => murmur(input, { variant: "64a", seed })).toThrow(InvalidOptionError);
    }
    for (const variant of ["1", "2", "2a", "3-32", "3-x86-128", "3-x64-128"] as const) {
      expect(() => murmur(input, { variant, seed: 2 ** 32 })).toThrow(InvalidOptionError);
    }
  });

  it("rejects a misspelled variant instead of hashing with the default", () => {
    expect(() => murmur(new Uint8Array(0), { variant: "3-128" as MurmurVariant })).toThrow(
      "Invalid option variant=3-128",
    );
  });

  it("refuses text at the byte entry", () => {
    expect(() => murmur("abc" as unknown as Uint8Array)).toThrow(HashError);
  });
});
