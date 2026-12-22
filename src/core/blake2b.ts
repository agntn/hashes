/**
 * BLAKE2b (RFC 7693) with any output length from 1 to 64 bytes: 64 for plain `blake2b`, 32 on
 * Sui, 28 for Cardano key hashes. An optional personalization serves Zcash, whose F4Jumble tags
 * every call with one. No key or salt. Words are 64-bit, held as low and high 32-bit halves.
 */
import { IV, compressTS, wasm } from "./blake2b-generated.ts";
import { InvalidOptionError } from "./errors.ts";
import { Blake2, assertBytes } from "./hasher.ts";

import { loadKernel } from "./wasm.ts";

function selectCompressor(): typeof compressTS {
  const kernel = loadKernel(wasm);
  if (!kernel) return compressTS;
  const { memory, compress: run } = kernel as {
    memory: WebAssembly.Memory;
    compress: (counter: number, lastMask: number) => void;
  };
  /** Stop short of the schedule at byte 192. */
  const scratch = new Int32Array(memory.buffer, 0, 48);
  const chain = scratch.subarray(0, 16);
  return (state, words, { counter, last }) => {
    chain.set(state);
    scratch.set(words, 16);
    run(counter, last ? -1 : 0);
    state.set(chain);
    scratch.fill(0);
  };
}

let compress: typeof compressTS | undefined;

/** Whether this platform stores typed arrays little-endian, so the block reads in place. */
const LITTLE_ENDIAN = /* @__PURE__ */ littleEndian();

/**
 * Reads the platform's byte order.
 *
 * @returns {boolean} True on a little-endian platform.
 */
function littleEndian(): boolean {
  return new Uint8Array(new Uint32Array([1]).buffer)[0] === 1;
}

/**
 * Reads bytes as little-endian halves, whatever order the platform keeps its own in.
 *
 * @param bytes - Four bytes per half.
 * @param halves - Filled in place.
 */
function readHalves(bytes: Uint8Array, halves: Int32Array): void {
  for (let i = 0; i < halves.length; i++) {
    const at = 4 * i;
    halves[i] =
      bytes[at]! | (bytes[at + 1]! << 8) | (bytes[at + 2]! << 16) | (bytes[at + 3]! << 24);
  }
}

/** BLAKE2b with an output of 1 to 64 bytes, an optional personalization and no key or salt. */
export class Blake2bHasher extends Blake2 {
  protected readonly state = new Int32Array(16);
  /** The block as thirty-two little-endian halves, a view on little-endian, a copy otherwise. */
  private readonly words = LITTLE_ENDIAN ? new Int32Array(this.block.buffer) : new Int32Array(32);

  /**
   * @param outputLength - Digest bytes, 1 to 64.
   * @param personalization - Up to 16 bytes, zero padded, as Python's `hashlib.blake2b(person=)`
   * takes it. Zcash's F4Jumble passes `UA_F4Jumble_H` or `UA_F4Jumble_G` and three counter bytes.
   */
  constructor(outputLength: number, personalization?: Uint8Array) {
    if (!Number.isInteger(outputLength) || outputLength < 1 || outputLength > 64) {
      throw new InvalidOptionError("outputLength", outputLength, "must be an integer from 1 to 64");
    }
    if (personalization !== undefined) {
      assertBytes(personalization, "personalization");
      if (personalization.length > 16) {
        throw new InvalidOptionError(
          "personalization",
          `${personalization.length} bytes`,
          "must be at most 16 bytes",
        );
      }
    }
    super(128, outputLength);
    this.state.set(IV);
    // Parameter block: digest length, no key, fanout 1, depth 1.
    this.state[0] = this.state[0]! ^ (0x01010000 | outputLength);
    if (personalization !== undefined) {
      // The parameter block ends with the personalization, which lands on the last four halves.
      const padded = new Uint8Array(16);
      padded.set(personalization);
      const person = new Int32Array(4);
      readHalves(padded, person);
      for (let i = 0; i < 4; i++) this.state[12 + i] = this.state[12 + i]! ^ person[i]!;
    }
  }

  protected compress(counter: number, last: boolean): void {
    if (!LITTLE_ENDIAN) readHalves(this.block, this.words);
    compress ??= LITTLE_ENDIAN ? selectCompressor() : compressTS;
    compress(this.state, this.words, { counter, last });
  }
}

/**
 * Computes BLAKE2b with the given output length.
 *
 * @param data - Bytes to hash.
 * @param outputLength - Output bytes, 1 to 64.
 * @param personalization - Up to 16 bytes, zero padded. Left out, the field stays zero.
 * @returns {Uint8Array} The digest.
 */
export function blake2b(
  data: Uint8Array,
  outputLength: number,
  personalization?: Uint8Array,
): Uint8Array {
  return new Blake2bHasher(outputLength, personalization).update(data).digest();
}
