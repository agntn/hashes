/** Austin Appleby's MurmurHash with little-endian reads on every host. */
import { InvalidOptionError } from "./errors.ts";
import { assertBytes, viewOf } from "./hasher.ts";
import { parseSeed, unsignedSeed } from "./seed.ts";

/** The two 128-bit variants are different hashes, not platform choices. */
export const MURMUR_VARIANTS = [
  "3-32",
  "1",
  "2",
  "2a",
  "64a",
  "64b",
  "3-x86-128",
  "3-x64-128",
] as const;

/** A MurmurHash variant. */
export type MurmurVariant = (typeof MURMUR_VARIANTS)[number];

/** What goes into MurmurHash besides the bytes. */
export interface MurmurParameters {
  /** Default: MurmurHash3 x86_32. */
  variant?: MurmurVariant;
  /** Unsigned, 64 bits for 64a and 64b, 32 otherwise. Default: 0. */
  seed?: number | bigint | string;
}

/**
 * The last word can be short, even empty.
 * @param view - Input bytes.
 * @param offset - Word's first byte.
 * @returns {number} Little-endian word, zero-padded.
 */
function tail32(view: DataView, offset: number): number {
  let word = 0;
  for (let i = Math.min(offset + 4, view.byteLength); i > offset; i--) {
    word = (word << 8) | view.getUint8(i - 1);
  }
  return word;
}

function tail64(view: DataView, offset: number): bigint {
  const low = tail32(view, offset) >>> 0;
  const high = tail32(view, offset + 4) >>> 0;
  return (BigInt(high) << 32n) | BigInt(low);
}

function digest32(hash: number): Uint8Array {
  const bytes = new Uint8Array(4);
  viewOf(bytes).setInt32(0, hash);
  return bytes;
}

function murmur1(view: DataView, seed: number): number {
  const m = 0xc6a4a793;
  let h = seed ^ Math.imul(view.byteLength, m);
  for (let i = 0; i < view.byteLength; i += 4) {
    const word = i + 4 <= view.byteLength ? view.getInt32(i, true) : tail32(view, i);
    h = Math.imul(h + word, m);
    h ^= h >>> 16;
  }
  h = Math.imul(h, m);
  h = Math.imul(h ^ (h >>> 10), m);
  return h ^ (h >>> 17);
}

const M2 = 0x5bd1e995;

function mix2(h: number, word: number): number {
  const k = Math.imul(word, M2);
  return Math.imul(h, M2) ^ Math.imul(k ^ (k >>> 24), M2);
}

function murmur2(view: DataView, seed: number, variant: "2" | "2a"): number {
  let h = variant === "2" ? seed ^ view.byteLength : seed;
  let i = 0;
  for (; i + 4 <= view.byteLength; i += 4) h = mix2(h, view.getInt32(i, true));
  if (variant === "2a") {
    h = mix2(mix2(h, tail32(view, i)), view.byteLength);
  } else if (i < view.byteLength) {
    h = Math.imul(h ^ tail32(view, i), M2);
  }
  h = Math.imul(h ^ (h >>> 13), M2);
  return h ^ (h >>> 15);
}

function murmur64a(view: DataView, seed: bigint): Uint8Array {
  const m = 0xc6a4a7935bd1e995n;
  let h = seed ^ BigInt.asUintN(64, BigInt(view.byteLength) * m);
  let i = 0;
  for (; i + 8 <= view.byteLength; i += 8) {
    let k = BigInt.asUintN(64, view.getBigUint64(i, true) * m);
    k = BigInt.asUintN(64, (k ^ (k >> 47n)) * m);
    h = BigInt.asUintN(64, (h ^ k) * m);
  }
  if (i < view.byteLength) h = BigInt.asUintN(64, (h ^ tail64(view, i)) * m);
  h = BigInt.asUintN(64, (h ^ (h >> 47n)) * m);
  const bytes = new Uint8Array(8);
  viewOf(bytes).setBigUint64(0, h ^ (h >> 47n));
  return bytes;
}

function murmur64b(view: DataView, seed: bigint): Uint8Array {
  let a = Number(seed & 0xffffffffn) ^ view.byteLength;
  let b = Number(seed >> 32n) | 0;
  let i = 0;
  for (; i + 8 <= view.byteLength; i += 8) {
    a = mix2(a, view.getInt32(i, true));
    b = mix2(b, view.getInt32(i + 4, true));
  }
  if (i + 4 <= view.byteLength) {
    a = mix2(a, view.getInt32(i, true));
    i += 4;
  }
  if (i < view.byteLength) b = Math.imul(b ^ tail32(view, i), M2);
  a = Math.imul(a ^ (b >>> 18), M2);
  b = Math.imul(b ^ (a >>> 22), M2);
  a = Math.imul(a ^ (b >>> 17), M2);
  b = Math.imul(b ^ (a >>> 19), M2);
  const bytes = new Uint8Array(8);
  const out = viewOf(bytes);
  out.setInt32(0, a);
  out.setInt32(4, b);
  return bytes;
}

function rotl32(word: number, bits: number): number {
  return (word << bits) | (word >>> (32 - bits));
}

function fmix32(h: number): number {
  h = Math.imul(h ^ (h >>> 16), 0x85ebca6b);
  h = Math.imul(h ^ (h >>> 13), 0xc2b2ae35);
  return h ^ (h >>> 16);
}

function mix32(word: number): number {
  return Math.imul(rotl32(Math.imul(word, 0xcc9e2d51), 15), 0x1b873593);
}

function murmur3x86_32(view: DataView, seed: number): number {
  let h = seed | 0;
  let i = 0;
  for (; i + 4 <= view.byteLength; i += 4) {
    h ^= mix32(view.getInt32(i, true));
    h = (Math.imul(rotl32(h, 13), 5) + 0xe6546b64) | 0;
  }
  if (i < view.byteLength) h ^= mix32(tail32(view, i));
  return fmix32(h ^ view.byteLength);
}

const X86_CONSTANTS = [0x239b961b, 0xab0e9789, 0x38b34ae5, 0xa1e38b93] as const;

function mixLane(word: number, lane: number): number {
  const k = rotl32(Math.imul(word, X86_CONSTANTS[lane]!), 15 + lane);
  return Math.imul(k, X86_CONSTANTS[(lane + 1) & 3]!);
}

function murmur3x86_128(view: DataView, seed: number): Uint8Array {
  let a = seed | 0;
  let b = a;
  let c = a;
  let d = a;
  let i = 0;
  for (; i + 16 <= view.byteLength; i += 16) {
    a ^= mixLane(view.getInt32(i, true), 0);
    a = (Math.imul(rotl32(a, 19) + b, 5) + 0x561ccd1b) | 0;
    b ^= mixLane(view.getInt32(i + 4, true), 1);
    b = (Math.imul(rotl32(b, 17) + c, 5) + 0x0bcaa747) | 0;
    c ^= mixLane(view.getInt32(i + 8, true), 2);
    c = (Math.imul(rotl32(c, 15) + d, 5) + 0x96cd1c35) | 0;
    d ^= mixLane(view.getInt32(i + 12, true), 3);
    d = (Math.imul(rotl32(d, 13) + a, 5) + 0x32ac3b17) | 0;
  }
  if (i < view.byteLength) a ^= mixLane(tail32(view, i), 0);
  if (i + 4 < view.byteLength) b ^= mixLane(tail32(view, i + 4), 1);
  if (i + 8 < view.byteLength) c ^= mixLane(tail32(view, i + 8), 2);
  if (i + 12 < view.byteLength) d ^= mixLane(tail32(view, i + 12), 3);
  a ^= view.byteLength;
  b ^= view.byteLength;
  c ^= view.byteLength;
  d ^= view.byteLength;
  a = (a + b + c + d) | 0;
  b = fmix32(b + a);
  c = fmix32(c + a);
  d = fmix32(d + a);
  a = (fmix32(a) + b + c + d) | 0;
  const bytes = new Uint8Array(16);
  const out = viewOf(bytes);
  out.setInt32(0, a, true);
  out.setInt32(4, b + a, true);
  out.setInt32(8, c + a, true);
  out.setInt32(12, d + a, true);
  return bytes;
}

function rotl64(word: bigint, bits: bigint): bigint {
  return BigInt.asUintN(64, (word << bits) | (word >> (64n - bits)));
}

function fmix64(h: bigint): bigint {
  h = BigInt.asUintN(64, (h ^ (h >> 33n)) * 0xff51afd7ed558ccdn);
  h = BigInt.asUintN(64, (h ^ (h >> 33n)) * 0xc4ceb9fe1a85ec53n);
  return h ^ (h >> 33n);
}

const C1 = 0x87c37b91114253d5n;
const C2 = 0x4cf5ad432745937fn;

function mixFirst(word: bigint): bigint {
  return BigInt.asUintN(64, rotl64(BigInt.asUintN(64, word * C1), 31n) * C2);
}

function mixSecond(word: bigint): bigint {
  return BigInt.asUintN(64, rotl64(BigInt.asUintN(64, word * C2), 33n) * C1);
}

function murmur3x64_128(view: DataView, seed: bigint): Uint8Array {
  let a = seed;
  let b = seed;
  let i = 0;
  for (; i + 16 <= view.byteLength; i += 16) {
    a ^= mixFirst(view.getBigUint64(i, true));
    a = BigInt.asUintN(64, (rotl64(a, 27n) + b) * 5n + 0x52dce729n);
    b ^= mixSecond(view.getBigUint64(i + 8, true));
    b = BigInt.asUintN(64, (rotl64(b, 31n) + a) * 5n + 0x38495ab5n);
  }
  if (i < view.byteLength) a ^= mixFirst(tail64(view, i));
  if (i + 8 < view.byteLength) b ^= mixSecond(tail64(view, i + 8));
  const length = BigInt(view.byteLength);
  a ^= length;
  b ^= length;
  a = BigInt.asUintN(64, a + b);
  b = fmix64(BigInt.asUintN(64, b + a));
  a = BigInt.asUintN(64, fmix64(a) + b);
  const bytes = new Uint8Array(16);
  const out = viewOf(bytes);
  out.setBigUint64(0, a, true);
  out.setBigUint64(8, b + a, true);
  return bytes;
}

function digest(view: DataView, variant: MurmurVariant, seed: bigint): Uint8Array {
  switch (variant) {
    case "1":
      return digest32(murmur1(view, Number(seed)));
    case "2":
    case "2a":
      return digest32(murmur2(view, Number(seed), variant));
    case "64a":
      return murmur64a(view, seed);
    case "64b":
      return murmur64b(view, seed);
    case "3-32":
      return digest32(murmur3x86_32(view, Number(seed)));
    case "3-x86-128":
      return murmur3x86_128(view, Number(seed));
    case "3-x64-128":
      return murmur3x64_128(view, seed);
    default:
      throw new InvalidOptionError("variant", variant, `use one of ${MURMUR_VARIANTS.join(", ")}`);
  }
}

const DEFAULT_OPTIONS: Readonly<MurmurParameters> = {};

/**
 * Computes MurmurHash3 x86_32 unless another variant is requested.
 * @param data - Bytes to hash.
 * @param options - Variant and unsigned seed.
 * @returns {Uint8Array} Big-endian integer or, at 128 bits, little-endian lanes.
 */
export function murmur(
  data: Uint8Array,
  options: Readonly<MurmurParameters> = DEFAULT_OPTIONS,
): Uint8Array {
  assertBytes(data, "data");
  const { variant = MURMUR_VARIANTS[0], seed } = options;
  const bits = variant === "64a" || variant === "64b" ? 64 : 32;
  return digest(viewOf(data), variant, unsignedSeed(parseSeed(seed), bits));
}
