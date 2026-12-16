/** SHA-2 (FIPS 180-4). SHA-512 stores the high half of each word first. */
import { HashError, InvalidOptionError } from "./errors.ts";
import { MerkleDamgard, assertBytes, viewOf, wordsToBytes } from "./hasher.ts";
import { compress512, pair512 } from "./sha512-runtime.ts";

/** SHA-256 round constants. */
const K256 = /* @__PURE__ */ new Int32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

/** SHA-256 initial value, which BLAKE2s shares. */
export const IV256 = /* @__PURE__ */ new Int32Array([
  0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
]);

/** Message schedule scratch, shared: hashing is synchronous. */
const W256 = new Int32Array(64);

/** SHA-256. */
export class Sha256Hasher extends MerkleDamgard {
  protected readonly state = IV256.slice();

  constructor() {
    super(64, 32, false);
  }

  protected compress(view: DataView, offset: number): void {
    const s = this.state;
    const w = W256;
    for (let i = 0; i < 16; i++) w[i] = view.getInt32(offset + i * 4);
    for (let i = 16; i < 64; i++) {
      const x = w[i - 15]!;
      const y = w[i - 2]!;
      const s0 = ((x >>> 7) | (x << 25)) ^ ((x >>> 18) | (x << 14)) ^ (x >>> 3);
      const s1 = ((y >>> 17) | (y << 15)) ^ ((y >>> 19) | (y << 13)) ^ (y >>> 10);
      w[i] = (s1 + w[i - 7]! + s0 + w[i - 16]!) | 0;
    }
    let a = s[0]!;
    let b = s[1]!;
    let c = s[2]!;
    let d = s[3]!;
    let e = s[4]!;
    let f = s[5]!;
    let g = s[6]!;
    let h = s[7]!;
    for (let i = 0; i < 64; i++) {
      const sigma1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
      const t1 = (h + sigma1 + ((e & f) ^ (~e & g)) + K256[i]! + w[i]!) | 0;
      const sigma0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
      const t2 = (sigma0 + ((a & b) ^ (a & c) ^ (b & c))) | 0;
      h = g;
      g = f;
      f = e;
      e = (d + t1) | 0;
      d = c;
      c = b;
      b = a;
      a = (t1 + t2) | 0;
    }
    s[0] = (s[0]! + a) | 0;
    s[1] = (s[1]! + b) | 0;
    s[2] = (s[2]! + c) | 0;
    s[3] = (s[3]! + d) | 0;
    s[4] = (s[4]! + e) | 0;
    s[5] = (s[5]! + f) | 0;
    s[6] = (s[6]! + g) | 0;
    s[7] = (s[7]! + h) | 0;
  }
}

class Sha256BlockHasher extends Sha256Hasher {
  midstate(block: Uint8Array): Uint8Array {
    this.compress(viewOf(block), 0);
    const out = new Uint8Array(32);
    wordsToBytes(this.state, out, 32, false);
    return out;
  }
}

/**
 * Stop after the first SHA-256 block, before padding.
 *
 * @param block - Exactly 64 bytes.
 * @returns {Uint8Array} Eight big-endian words in a fresh array.
 */
export function sha256Midstate(block: Uint8Array): Uint8Array {
  assertBytes(block, "block");
  if (block.length !== 64) throw new HashError(`block must be 64 bytes, not ${block.length}`);
  return new Sha256BlockHasher().midstate(block);
}

/** SHA-224 initial value. */
const IV224 = /* @__PURE__ */ new Int32Array([
  0xc1059ed8, 0x367cd507, 0x3070dd17, 0xf70e5939, 0xffc00b31, 0x68581511, 0x64f98fa7, 0xbefa4fa4,
]);

/**
 * SHA-224: SHA-256 from its own initial value, cut to 28 bytes. A subclass, not a length of
 * `Sha256Hasher`: a length guard would pull `errors.ts` into a bundle of `sha256` alone, 581 bytes.
 */
export class Sha224Hasher extends Sha256Hasher {
  override readonly outputLength = 28;

  constructor() {
    super();
    this.state.set(IV224);
  }
}

/** SHA-512 initial value. */
const IV512 = /* @__PURE__ */ new Int32Array([
  0x6a09e667, 0xf3bcc908, 0xbb67ae85, 0x84caa73b, 0x3c6ef372, 0xfe94f82b, 0xa54ff53a, 0x5f1d36f1,
  0x510e527f, 0xade682d1, 0x9b05688c, 0x2b3e6c1f, 0x1f83d9ab, 0xfb41bd6b, 0x5be0cd19, 0x137e2179,
]);

/** SHA-384 initial value. */
const IV384 = /* @__PURE__ */ new Int32Array([
  0xcbbb9d5d, 0xc1059ed8, 0x629a292a, 0x367cd507, 0x9159015a, 0x3070dd17, 0x152fecd8, 0xf70e5939,
  0x67332667, 0xffc00b31, 0x8eb44a87, 0x68581511, 0xdb0c2e0d, 0x64f98fa7, 0x47b5481d, 0xbefa4fa4,
]);

/** SHA-512, or SHA-384 with a 48-byte output. */
export class Sha512Hasher extends MerkleDamgard {
  protected readonly state: Int32Array;

  /**
   * @param outputLength - 64 for SHA-512, 48 for SHA-384.
   */
  constructor(outputLength: 48 | 64 = 64) {
    // Any other length would truncate SHA-512 under its own IV, which is no standard hash.
    if (outputLength !== 48 && outputLength !== 64) {
      throw new InvalidOptionError("outputLength", outputLength, "must be 48 or 64");
    }
    super(128, outputLength, false);
    this.state = (outputLength === 48 ? IV384 : IV512).slice();
  }

  protected compress(view: DataView, offset: number): void {
    compress512(this.state, view, offset);
  }
}

/** SHA-384: SHA-512 from its own initial value, cut to 48 bytes. */
export class Sha384Hasher extends Sha512Hasher {
  constructor() {
    super(48);
  }
}

/** SHA-512/224 initial value. */
const IV512_224 = /* @__PURE__ */ new Int32Array([
  0x8c3d37c8, 0x19544da2, 0x73e19966, 0x89dcd4d6, 0x1dfab7ae, 0x32ff9c82, 0x679dd514, 0x582f9fcf,
  0x0f6d2b69, 0x7bd44da8, 0x77e36f73, 0x04c48942, 0x3f9d85a8, 0x6a1d36c8, 0x1112e6ad, 0x91d692a1,
]);

/** SHA-512/256 initial value. */
const IV512_256 = /* @__PURE__ */ new Int32Array([
  0x22312194, 0xfc2bf72c, 0x9f555fa3, 0xc84c64c2, 0x2393b86b, 0x6f53b151, 0x96387719, 0x5940eabd,
  0x96283ee2, 0xa88effe3, 0xbe5e1e25, 0x53863992, 0x2b0199fc, 0x2c85b8aa, 0x0eb72ddc, 0x81c52ca2,
]);

/** SHA-512/224 or SHA-512/256: SHA-512 from the initial value FIPS 180-4 derives for the length. */
export class Sha512tHasher extends Sha512Hasher {
  override readonly outputLength: number;

  /**
   * @param outputLength - 28 for SHA-512/224, 32 for SHA-512/256.
   */
  constructor(outputLength: 28 | 32) {
    if (outputLength !== 28 && outputLength !== 32) {
      throw new InvalidOptionError("outputLength", outputLength, "must be 28 or 32");
    }
    super();
    this.outputLength = outputLength;
    this.state.set(outputLength === 28 ? IV512_224 : IV512_256);
  }
}

/**
 * SHA-256 of the input.
 *
 * @param data - Bytes to hash.
 * @returns {Uint8Array} 32 bytes.
 */
export function sha256(data: Uint8Array): Uint8Array {
  return new Sha256Hasher().update(data).digest();
}

/** SHA-256 ending inside a byte, padded here: in `MerkleDamgard` it cost every MD bundle 45 B. */
class Sha256BitHasher extends Sha256Hasher {
  /**
   * Hashes a message ending in a partial byte, kept for the tail even when it ends a block.
   *
   * @param data - The message, its last byte partial and zero below the message.
   * @param bitLength - Bits in the message, never a multiple of 8.
   * @returns {Uint8Array} 32 bytes.
   */
  digestBits(data: Uint8Array, bitLength: number): Uint8Array {
    const whole = data.length - 1 - ((data.length - 1) % 64);
    const view = viewOf(data);
    for (let offset = 0; offset < whole; offset += 64) this.compress(view, offset);
    const rest = data.length - whole;
    const tail = new Uint8Array(rest + 8 > 64 ? 128 : 64);
    tail.set(data.subarray(whole));
    tail[rest - 1]! |= 0x80 >> (bitLength % 8);
    const tailView = viewOf(tail);
    tailView.setUint32(tail.length - 8, Math.floor(bitLength / 0x1_0000_0000));
    tailView.setUint32(tail.length - 4, bitLength % 0x1_0000_0000);
    for (let offset = 0; offset < tail.length; offset += 64) this.compress(tailView, offset);
    const out = new Uint8Array(32);
    wordsToBytes(this.state, out, 32, false);
    return out;
  }
}

/**
 * SHA-256 of a message whose last byte is partial: the seven bits `1111111` are `fe` and 7.
 *
 * @param data - The message, packed from the top bit of its first byte.
 * @param bitLength - Bits of `data` that belong to the message, the rest of the last byte zero.
 * @returns {Uint8Array} 32 bytes.
 */
export function sha256Bits(data: Uint8Array, bitLength: number): Uint8Array {
  assertBytes(data, "data");
  if (!Number.isSafeInteger(bitLength) || bitLength < 0) {
    throw new InvalidOptionError("bitLength", bitLength, "must be a whole number of bits from 0");
  }
  const bytes = Math.ceil(bitLength / 8);
  if (bytes !== data.length) {
    throw new InvalidOptionError(
      "bitLength",
      bitLength,
      `needs ${bytes} bytes of input, not ${data.length}`,
    );
  }
  const bits = bitLength % 8;
  if (bits === 0) return sha256(data);
  const last = data[bytes - 1]!;
  if ((last & (0xff >> bits)) !== 0) {
    throw new InvalidOptionError(
      "bitLength",
      bitLength,
      `leaves bits set past the message in its last byte ${last.toString(16).padStart(2, "0")}: pack the message from the top bit and zero the rest`,
    );
  }
  return new Sha256BitHasher().digestBits(data, bitLength);
}

/**
 * SHA-224 of the input.
 *
 * @param data - Bytes to hash.
 * @returns {Uint8Array} 28 bytes.
 */
export function sha224(data: Uint8Array): Uint8Array {
  return new Sha224Hasher().update(data).digest();
}

/**
 * SHA-384 of the input.
 *
 * @param data - Bytes to hash.
 * @returns {Uint8Array} 48 bytes.
 */
export function sha384(data: Uint8Array): Uint8Array {
  return new Sha384Hasher().update(data).digest();
}

/**
 * SHA-512 of the input.
 *
 * @param data - Bytes to hash.
 * @returns {Uint8Array} 64 bytes.
 */
export function sha512(data: Uint8Array): Uint8Array {
  return new Sha512Hasher().update(data).digest();
}

/**
 * Hashes each message separately, pairing adjacent inputs when their padded sizes match.
 *
 * @param inputs - Messages in order.
 * @returns {Uint8Array[]} One independent digest per message.
 */
export function sha512Batch(inputs: readonly Uint8Array[]): Uint8Array[] {
  if (!Array.isArray(inputs as unknown))
    throw new HashError("inputs must be an array of Uint8Array messages");
  const results: Uint8Array[] = [];
  for (let i = 0; i < inputs.length; i++) {
    const first = inputs[i]!;
    assertBytes(first, "data");
    if (i + 1 < inputs.length) {
      const second = inputs[i + 1]!;
      assertBytes(second, "data");
      const pair = pair512(IV512, [first, second]);
      if (pair) {
        results.push(pair[0], pair[1]);
        i++;
        continue;
      }
    }
    results.push(sha512(first));
  }
  return results;
}

/**
 * SHA-256 of SHA-256, which Bitcoin hashes blocks, transactions and checksums with.
 *
 * @param data - Bytes to hash.
 * @returns {Uint8Array} 32 bytes.
 */
export function sha256d(data: Uint8Array): Uint8Array {
  return sha256(sha256(data));
}
